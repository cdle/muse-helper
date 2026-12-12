package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"muse-helper/internal/model"
)

func mockAccount(id string) model.Account {
	return model.Account{ID: id, Alias: "测试账号", Contact: "fixture@example.invalid", Enabled: true, AutoApprove: true, Proxy: model.Proxy{Mode: "http", Address: "127.0.0.1:18080", Password: "public-proxy-fixture"}, Policy: model.DefaultPolicy(), VMs: []model.VM{{ID: "vm-fixture", Name: "测试 VM", Enabled: true, AutoApprove: true}}, RememberPassword: true, Password: "public-password-fixture", Session: "public-session-fixture"}
}
func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestStoreEncryptedPersistenceAndPermissions(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := mockAccount("account-a")
	if err := s.SaveAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	settings := model.Settings{GlobalAutoApprove: true, DefaultProxy: model.Proxy{Mode: "socks5", Address: "proxy.example.invalid:1080", Password: "global-fixture-secret"}, BarkURL: "https://push.example.invalid/test-fixture"}
	if err := s.SaveSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAudit(ctx, model.Audit{AccountID: a.ID, Action: "mock", Result: "observed", Target: "private-target.invalid"}); err != nil {
		t.Fatal(err)
	}
	var mode string
	var timeout int
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || timeout != 5000 {
		t.Fatal("SQLite 配置无效", mode, timeout)
	}
	for _, name := range []string{databaseName, keyName, databaseName + "-wal", databaseName + "-shm"} {
		info, err := os.Stat(filepath.Join(s.dir, name))
		if err != nil {
			if runtime.GOOS == "darwin" && name == databaseName+"-shm" && os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && (info.Mode().Perm()&0077 != 0 || info.Mode().Perm()&0600 != 0600) {
			t.Fatalf("%s 权限为 %04o", name, info.Mode().Perm())
		}
	}
	info, err := os.Stat(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Fatalf("目录权限为 %04o", info.Mode().Perm())
	}
	for _, name := range []string{databaseName, databaseName + "-wal"} {
		raw, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{a.Contact, a.Password, a.Session, a.Proxy.Password, settings.DefaultProxy.Password, settings.BarkURL, "private-target.invalid"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("%s 包含未加密测试字段", name)
			}
		}
	}
	got, err := s.Account(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Session != a.Session || got.Password != a.Password || got.Proxy.Password != a.Proxy.Password || got.Contact != a.Contact {
		t.Fatal("账号未完整恢复")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, err = s2.Account(ctx, a.ID)
	if err != nil || got.Session != a.Session {
		t.Fatal("重启恢复失败", err)
	}
}
func TestStoreCiphertextBoundToRecord(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAccount(ctx, mockAccount("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE accounts SET value=(SELECT value FROM accounts WHERE id='a') WHERE id='b'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Account(ctx, "b"); err == nil {
		t.Fatal("跨账号替换密文未被拒绝")
	}
}

func TestDatabaseConnectionReplacementKeepsPragmas(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	// Closing idle connections models database/sql discarding a connection after
	// an interrupted operation and forces every query onto a fresh connection.
	s.db.SetMaxIdleConns(0)
	for _, check := range []struct {
		query string
		want  int
	}{{"PRAGMA busy_timeout", 5000}, {"PRAGMA foreign_keys", 1}, {"PRAGMA synchronous", 2}} {
		var got int
		if err := s.db.QueryRowContext(ctx, check.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != check.want {
			t.Fatalf("新连接 %s = %d，预期 %d", check.query, got, check.want)
		}
	}
	if a, err := s.Account(ctx, "a"); err != nil || a.Session != mockAccount("a").Session {
		t.Fatal("更换连接后账号恢复失败", err)
	}
}

func TestDatabasePathWithURICharactersAndBackup(t *testing.T) {
	name := "state # % 数据"
	if runtime.GOOS != "windows" {
		name += " ?"
	}
	dir := filepath.Join(t.TempDir(), name)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err = s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	backupPath, err := s.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := Open(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	if a, err := backup.Account(ctx, "a"); err != nil || a.Session != mockAccount("a").Session {
		t.Fatal("特殊字符路径备份恢复失败", err)
	}
}
func TestStoreMissingOrWrongKeyRejected(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	keyPath := filepath.Join(dir, keyName)
	original, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir); err == nil {
		t.Fatal("缺失主密钥未被拒绝")
	}
	if _, err = os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("缺失密钥被静默重建")
	}
	wrong := bytes.Repeat([]byte{1}, 32)
	if err = os.WriteFile(keyPath, wrong, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir); err == nil {
		t.Fatal("错误主密钥未被拒绝")
	}
	if err = os.WriteFile(keyPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal("原密钥恢复失败", err)
	}
	s.Close()
}
func TestStoreAdminCredentialsAndAccountDeletion(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	pass := "public-admin-fixture-123"
	if err := s.SetAdmin(ctx, pass); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdmin(ctx, "another-public-fixture"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatal("管理员被重新初始化", err)
	}
	if !s.CheckAdmin(ctx, pass) || s.CheckAdmin(ctx, "wrong-public-fixture") {
		t.Fatal("管理员密码校验失败")
	}
	has, err := s.HasAdmin(ctx)
	if err != nil || !has {
		t.Fatal("初始化状态无效")
	}
	if err = s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"admin", "account"} {
		account := ""
		if id == "account" {
			account = "a"
		}
		if err = s.PutCredential(ctx, id, model.Credential{Kind: "mcp", AccountID: account, Hash: "public-hash-fixture", Expires: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.DeleteAccount(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Account(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("账号未删除")
	}
	if _, err = s.Credential(ctx, "account"); !errors.Is(err, ErrNotFound) {
		t.Fatal("账号凭据未撤销")
	}
	if _, err = s.Credential(ctx, "admin"); err != nil {
		t.Fatal("管理员凭据意外删除")
	}
}
func TestStoreSnapshotRestoreAndBackup(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.SetAdmin(ctx, "public-backup-admin-fixture"); err != nil {
		t.Fatal(err)
	}
	a := mockAccount("a")
	if err := s.SaveAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSettings(ctx, model.Settings{GlobalAutoApprove: true, DefaultProxy: model.Proxy{Mode: "direct"}}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.Snapshot(ctx, "full")
	if err != nil {
		t.Fatal(err)
	}
	backup, err := s.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(backup, filepath.Join(s.dir, "backups")) {
		t.Fatal("备份不在私有目录")
	}
	bs, err := Open(backup)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := bs.Account(ctx, "a")
	if err != nil || ba.Session != a.Session {
		t.Fatal("一致性备份无法恢复", err)
	}
	if !bs.CheckAdmin(ctx, "public-backup-admin-fixture") {
		t.Fatal("导入前备份未保留原管理员")
	}
	bs.Close()
	if err = s.PutCredential(ctx, "public-id", model.Credential{Kind: "session", Hash: "public-hash"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Restore(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasAdmin(ctx); err != nil || has {
		t.Fatal("导入未撤销原管理员", err)
	}
	got, err := s.Account(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if settings.GlobalAutoApprove || got.AutoApprove || got.VMs[0].AutoApprove {
		t.Fatal("导入自动审批未关闭")
	}
	if got.Session != a.Session {
		t.Fatal("完整迁移丢失会话")
	}
	if _, err = s.Credential(ctx, "public-id"); !errors.Is(err, ErrNotFound) {
		t.Fatal("导入未撤销旧凭据")
	}
	config, err := s.Snapshot(ctx, "config")
	if err != nil {
		t.Fatal(err)
	}
	if config.Accounts[0].Session != "" || config.Accounts[0].Password != "" || config.Accounts[0].Proxy.Password != "" {
		t.Fatal("仅配置包含敏感字段")
	}
	invalid := snapshot
	invalid.Schema++
	if err = s.Restore(ctx, invalid); err == nil {
		t.Fatal("未知 schema 未拒绝")
	}
	remaining, err := s.Account(ctx, "a")
	if err != nil || remaining.Session != a.Session {
		t.Fatal("拒绝导入破坏现有数据")
	}
}
func TestUnknownDatabaseSchemaRejected(t *testing.T) {
	s := newStore(t)
	dir := s.dir
	if _, err := s.db.Exec("PRAGMA user_version=100"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(dir); err == nil {
		t.Fatal("未知数据库 schema 未拒绝")
	}
}
func TestSymlinkKeyRejected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, keyName)); err != nil {
		t.Skip("文件系统不支持符号链接", err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("主密钥符号链接未拒绝")
	}
}

func TestConcurrentUpdatesPreserveBothFields(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.SaveAccount(ctx, mockAccount("a")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.UpdateAccount(ctx, "a", func(a *model.Account) error {
				if i == 0 {
					a.Session = "rotated-public-session-fixture"
				} else {
					a.Policy.Mode = "whitelist"
				}
				return nil
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	a, err := s.Account(ctx, "a")
	if err != nil || a.Session != "rotated-public-session-fixture" || a.Policy.Mode != "whitelist" {
		t.Fatal("并发更新覆盖其他字段", err)
	}
	if err = s.UpdateAccount(ctx, "missing", func(*model.Account) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Fatal("不存在的账号不应被创建", err)
	}
	if err = s.UpdateAccount(ctx, "a", func(a *model.Account) error { a.ID = "other"; return nil }); err == nil {
		t.Fatal("账号标识被更改")
	}
}

func TestCredentialCanOnlyBeConsumedOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.PutCredential(ctx, "one-use", model.Credential{Kind: "login_link", Hash: "public-hash-fixture"}); err != nil {
		t.Fatal(err)
	}
	var successful atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := s.ConsumeCredential(ctx, "one-use")
			if err == nil {
				if c.Kind != "login_link" {
					errs <- errors.New("一次性凭据类型无效")
				}
				successful.Add(1)
			} else if !errors.Is(err, ErrNotFound) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if successful.Load() != 1 {
		t.Fatalf("一次性凭据被成功使用 %d 次", successful.Load())
	}
}

func TestRejectedCredentialProofDoesNotConsumeLink(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	expected := model.Credential{Kind: "login_link", Hash: "public-proof-fixture", Expires: time.Now().Add(time.Minute)}
	if err := s.PutCredential(ctx, "one-use", expected); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("测试证明不匹配")
	if _, err := s.ConsumeCredentialIf(ctx, "one-use", func(model.Credential) error { return rejected }); !errors.Is(err, rejected) {
		t.Fatal("错误证明未拒绝", err)
	}
	remaining, err := s.Credential(ctx, "one-use")
	if err != nil || remaining.Hash != expected.Hash {
		t.Fatal("错误证明消耗了链接", err)
	}
	accepted, err := s.ConsumeCredentialIf(ctx, "one-use", func(c model.Credential) error {
		if c.Kind != expected.Kind || c.Hash != expected.Hash || !c.Expires.After(time.Now()) {
			return rejected
		}
		return nil
	})
	if err != nil || accepted.Hash != expected.Hash {
		t.Fatal("有效证明兑换失败", err)
	}
	if _, err = s.Credential(ctx, "one-use"); !errors.Is(err, ErrNotFound) {
		t.Fatal("有效兑换未消耗链接", err)
	}
}

func TestRestoreWithBackupRollsBackOnWriteFailure(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	before := mockAccount("existing")
	if err := s.SaveAccount(ctx, before); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCredential(ctx, "existing-credential", model.Credential{Kind: "mcp", Hash: "public-hash-fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER reject_import BEFORE INSERT ON accounts WHEN NEW.id = 'imported' BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END`); err != nil {
		t.Fatal(err)
	}
	imported := mockAccount("imported")
	snapshot := model.Snapshot{Schema: model.SchemaVersion, Mode: "full", Settings: model.Settings{DefaultProxy: model.Proxy{Mode: "direct"}}, Accounts: []model.Account{imported}}
	backupPath, err := s.RestoreWithBackup(ctx, snapshot)
	if err == nil || backupPath == "" {
		t.Fatal("失败导入应保留备份并返回错误")
	}
	if !snapshot.Accounts[0].VMs[0].AutoApprove {
		t.Fatal("恢复修改了调用方快照")
	}
	current, err := s.Account(ctx, before.ID)
	if err != nil || current.Session != before.Session {
		t.Fatal("失败恢复未回滚原账号", err)
	}
	if _, err = s.Credential(ctx, "existing-credential"); err != nil {
		t.Fatal("失败恢复未回滚原凭据", err)
	}
	if _, err = s.Account(ctx, imported.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("失败恢复留下部分导入数据", err)
	}
	backup, err := Open(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	previous, err := backup.Account(ctx, before.ID)
	if err != nil || previous.Session != before.Session {
		t.Fatal("导入前备份不完整", err)
	}
}
