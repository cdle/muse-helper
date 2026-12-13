// Package bundle creates authenticated, passphrase-encrypted migration files.
package bundle

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"

	"muse-helper/internal/model"
	"muse-helper/internal/store"
)

const MaxSize = 16 << 20
const formatName = "muse-helper-bundle-v1"
const kdfName = "argon2id-t3-m65536-p1"

type envelope struct {
	Format     string `json:"format"`
	Schema     int    `json:"schema"`
	KDF        string `json:"kdf"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}
type payload struct {
	Checksum []byte          `json:"checksum"`
	Snapshot json.RawMessage `json:"snapshot"`
}

func Seal(snapshot model.Snapshot, passphrase string) ([]byte, error) {
	if err := store.ValidateSnapshot(snapshot); err != nil {
		return nil, err
	}
	if err := checkPassphrase(passphrase); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > MaxSize/2 {
		return nil, errors.New("迁移配置过大")
	}
	digest := sha256.Sum256(raw)
	plain, err := json.Marshal(payload{Checksum: digest[:], Snapshot: raw})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	salt := make([]byte, 16)
	if _, err = io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := derive(passphrase, salt)
	defer clear(key)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := envelope{Format: formatName, Schema: model.SchemaVersion, KDF: kdfName, Salt: salt, Nonce: nonce}
	out.Ciphertext = aead.Seal(nil, nonce, plain, aad(out))
	return json.MarshalIndent(out, "", "  ")
}
func Open(data []byte, passphrase string) (model.Snapshot, error) {
	var snapshot model.Snapshot
	if len(data) == 0 || len(data) > MaxSize {
		return snapshot, errors.New("bundle 大小无效")
	}
	if err := checkPassphrase(passphrase); err != nil {
		return snapshot, err
	}
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return snapshot, errors.New("bundle 格式无效")
	}
	if e.Format != formatName || e.KDF != kdfName {
		return snapshot, errors.New("bundle 格式或密钥派生版本不受支持")
	}
	if e.Schema != model.SchemaVersion {
		return snapshot, fmt.Errorf("bundle schema %d 不受支持，当前为 %d", e.Schema, model.SchemaVersion)
	}
	if len(e.Salt) != 16 || len(e.Nonce) != 12 || len(e.Ciphertext) < 16 || len(e.Ciphertext) > MaxSize {
		return snapshot, errors.New("bundle 加密参数无效")
	}
	key := derive(passphrase, e.Salt)
	defer clear(key)
	aead, err := newAEAD(key)
	if err != nil {
		return snapshot, err
	}
	plain, err := aead.Open(nil, e.Nonce, e.Ciphertext, aad(e))
	if err != nil {
		return snapshot, errors.New("bundle 口令错误或文件已损坏")
	}
	defer clear(plain)
	var p payload
	if err = json.Unmarshal(plain, &p); err != nil {
		return snapshot, errors.New("bundle 内容格式无效")
	}
	defer clear(p.Snapshot)
	digest := sha256.Sum256(p.Snapshot)
	if len(p.Checksum) != len(digest) || subtle.ConstantTimeCompare(p.Checksum, digest[:]) != 1 {
		return snapshot, errors.New("bundle 内容校验失败")
	}
	if err = json.Unmarshal(p.Snapshot, &snapshot); err != nil {
		return snapshot, errors.New("bundle 配置格式无效")
	}
	if err = store.ValidateSnapshot(snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}
func checkPassphrase(passphrase string) error {
	if len(passphrase) == 0 || len(passphrase) > 1024 {
		return errors.New("bundle 口令不能为空且不超过 1024 字节")
	}
	return nil
}
func derive(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 1, 32)
}
func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func aad(e envelope) []byte {
	return []byte(fmt.Sprintf("%s\n%d\n%s\n%s", e.Format, e.Schema, e.KDF, base64.RawStdEncoding.EncodeToString(e.Salt)))
}
func Export(ctx context.Context, s *store.Store, mode, passphrase string) ([]byte, error) {
	snapshot, err := s.Snapshot(ctx, mode)
	if err != nil {
		return nil, err
	}
	return Seal(snapshot, passphrase)
}

type ImportResult struct {
	BackupPath string   `json:"backup_path"`
	Warnings   []string `json:"warnings"`
	Accounts   int      `json:"accounts"`
}

func Import(ctx context.Context, s *store.Store, data []byte, passphrase string, vmMode bool) (ImportResult, error) {
	result := ImportResult{Warnings: []string{}}
	snapshot, err := Open(data, passphrase)
	if err != nil {
		return result, err
	}
	snapshot.Settings.VMMode = vmMode
	// Import is always a pause point. The destination operator explicitly enables
	// automatic decisions after checking the new machine and proxy reachability.
	snapshot.Settings.GlobalAutoApprove = false
	for i := range snapshot.Accounts {
		a := &snapshot.Accounts[i]
		a.AutoApprove = false
		for j := range a.VMs {
			a.VMs[j].AutoApprove = false
		}
		proxy := a.Proxy
		if a.UseDefaultProxy {
			proxy = snapshot.Settings.DefaultProxy
		}
		if err = proxy.Validate(vmMode); err != nil {
			a.Enabled = false
			result.Warnings = append(result.Warnings, fmt.Sprintf("账号 %s 已暂停：%s", a.Alias, err.Error()))
		}
	}
	if vmMode {
		result.Warnings = append(result.Warnings, "Muse VM 首次使用前，请手动放行外部代理服务器；muse.ai 与 hatch.metaaivm.com 的硬屏蔽不能靠直连解决")
	}
	result.Warnings = append(result.Warnings, "导入后全局、账号和 VM 自动审批均关闭；旧 MCP 令牌已撤销，请在目标机重新生成")
	result.BackupPath, err = s.RestoreWithBackup(ctx, snapshot)
	if err != nil {
		return result, err
	}
	result.Accounts = len(snapshot.Accounts)
	return result, nil
}
