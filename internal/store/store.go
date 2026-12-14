// Package store persists authenticated ciphertext in a private SQLite directory.
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"

	"muse-helper/internal/model"
)

var ErrNotFound = errors.New("记录不存在")
var ErrAlreadyInitialized = errors.New("管理员已初始化")

const databaseName = "muse-helper.db"
const keyName = "master.key"

type Store struct {
	db    *sql.DB
	dir   string
	key   []byte
	aead  cipher.AEAD
	write sync.Mutex
}

func Open(dir string) (*Store, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = privateDir(absolute); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(absolute, databaseName)
	info, statErr := os.Lstat(dbPath)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return nil, errors.New("数据库必须为普通文件")
	}
	keyPath := filepath.Join(absolute, keyName)
	key, err := readPrivate(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		if statErr == nil && info.Size() > 0 {
			return nil, errors.New("数据库已存在但主密钥缺失；请从同一份备份恢复数据库与 master.key")
		}
		key = make([]byte, 32)
		if _, err = io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		if err = writePrivateExclusive(keyPath, key); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("主密钥文件长度无效")
	}
	f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", databaseDSN(dbPath))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	block, err := aes.NewCipher(key)
	if err != nil {
		db.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, dir: absolute, key: key, aead: aead}
	if err = s.initialize(context.Background()); err != nil {
		db.Close()
		clear(key)
		return nil, err
	}
	return s, nil
}

func databaseDSN(path string) string {
	path = filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	// macOS network volumes require flock locks and a private WAL index.
	// Take an exclusive lock before entering WAL; no shared-memory mapping is used.
	if runtime.GOOS == "darwin" {
		q.Set("vfs", "unix-flock")
		q.Add("_pragma", "locking_mode(EXCLUSIVE)")
	}
	for _, pragma := range []string{"busy_timeout(5000)", "foreign_keys(1)", "synchronous(FULL)"} {
		q.Add("_pragma", pragma)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Store) initialize(ctx context.Context) error {
	for _, q := range []string{"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000", "PRAGMA foreign_keys=ON", "PRAGMA synchronous=FULL"} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("初始化 SQLite: %w", err)
		}
	}
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 0 && version != model.SchemaVersion {
		return fmt.Errorf("数据库 schema %d 不受支持，当前为 %d", version, model.SchemaVersion)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, value BLOB NOT NULL);`); err != nil {
		return err
	}
	var marker []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE name='key_check'").Scan(&marker)
	if errors.Is(err, sql.ErrNoRows) {
		b, e := s.seal("meta:key_check", []byte("muse-helper encrypted state v1"))
		if e != nil {
			return e
		}
		if _, e = s.db.ExecContext(ctx, "INSERT INTO meta(name,value) VALUES('key_check',?)", b); e != nil {
			return e
		}
	} else if err != nil {
		return err
	} else {
		v, e := s.open("meta:key_check", marker)
		if e != nil || string(v) != "muse-helper encrypted state v1" {
			return errors.New("主密钥无法解密数据库；请恢复匹配的 master.key")
		}
	}
	if _, err = s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", model.SchemaVersion)); err != nil {
		return err
	}
	return s.privateFiles()
}
func (s *Store) Dir() string  { return s.dir }
func (s *Store) Close() error { return s.db.Close() }
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("数据目录必须为真实目录")
	}
	return os.Chmod(dir, 0700)
}
func readPrivate(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("私有文件必须为普通文件")
	}
	if err = os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}
func writePrivateExclusive(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	return err
}
func (s *Store) privateFiles() error {
	// Windows Chmod only changes the read-only attribute; it does not set ACLs.
	// Updating attributes on SQLite's live WAL-index can fail with a sharing
	// violation. Windows access control relies on existing filesystem ACLs.
	if runtime.GOOS == "windows" {
		return nil
	}
	for _, n := range []string{databaseName, databaseName + "-wal", databaseName + "-shm", keyName} {
		if err := os.Chmod(filepath.Join(s.dir, n), 0600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
func (s *Store) seal(aad string, b []byte) ([]byte, error) {
	n := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, n); err != nil {
		return nil, err
	}
	return s.aead.Seal(n, n, b, []byte(aad)), nil
}
func (s *Store) open(aad string, b []byte) ([]byte, error) {
	if len(b) < s.aead.NonceSize()+s.aead.Overhead() {
		return nil, errors.New("存储密文无效")
	}
	n := b[:s.aead.NonceSize()]
	v, err := s.aead.Open(nil, n, b[len(n):], []byte(aad))
	if err != nil {
		return nil, errors.New("存储认证失败")
	}
	return v, nil
}
func (s *Store) marshal(aad string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return s.seal(aad, b)
}
func (s *Store) unmarshal(aad string, b []byte, v any) error {
	p, err := s.open(aad, b)
	if err != nil {
		return err
	}
	defer clear(p)
	if err = json.Unmarshal(p, v); err != nil {
		return errors.New("存储记录格式无效")
	}
	return nil
}

func (s *Store) Accounts(ctx context.Context) ([]model.Account, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,value FROM accounts ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Account{}
	for rows.Next() {
		var id string
		var b []byte
		if err = rows.Scan(&id, &b); err != nil {
			return nil, err
		}
		var a model.Account
		if err = s.unmarshal("account:"+id, b, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (s *Store) Account(ctx context.Context, id string) (model.Account, error) {
	var a model.Account
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM accounts WHERE id=?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	err = s.unmarshal("account:"+id, b, &a)
	return a, err
}
func (s *Store) SaveAccount(ctx context.Context, a model.Account) error {
	if err := a.Validate(); err != nil {
		return err
	}
	a.UpdatedAt = time.Now().UTC()
	if !a.RememberPassword {
		a.Password = ""
	}
	b, err := s.marshal("account:"+a.ID, a)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	_, err = s.db.ExecContext(ctx, "INSERT INTO accounts(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value", a.ID, b)
	if err == nil {
		err = s.privateFiles()
	}
	return err
}

// UpdateAccount serializes a read-modify-write operation with every other
// writer. The callback must only edit the supplied account and must not call
// Store methods: the transaction owns the single SQLite connection.
func (s *Store) UpdateAccount(ctx context.Context, id string, update func(*model.Account) error) error {
	if update == nil {
		return errors.New("账号更新操作缺失")
	}
	s.write.Lock()
	defer s.write.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var b []byte
	if err = tx.QueryRowContext(ctx, "SELECT value FROM accounts WHERE id=?", id).Scan(&b); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var a model.Account
	if err = s.unmarshal("account:"+id, b, &a); err != nil {
		return err
	}
	if err = update(&a); err != nil {
		return err
	}
	if a.ID != id {
		return errors.New("更新不能更改账号标识")
	}
	if err = a.Validate(); err != nil {
		return err
	}
	a.UpdatedAt = time.Now().UTC()
	if !a.RememberPassword {
		a.Password = ""
	}
	b, err = s.marshal("account:"+id, a)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE accounts SET value=? WHERE id=?", b, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteAccount(ctx context.Context, id string) error {
	s.write.Lock()
	defer s.write.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM accounts WHERE id=?", id); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,value FROM credentials")
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var k string
		var b []byte
		if err = rows.Scan(&k, &b); err != nil {
			rows.Close()
			return err
		}
		var c model.Credential
		if err = s.unmarshal("credential:"+k, b, &c); err != nil {
			rows.Close()
			return err
		}
		if c.AccountID == id {
			ids = append(ids, k)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, k := range ids {
		if _, err = tx.ExecContext(ctx, "DELETE FROM credentials WHERE id=?", k); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) Settings(ctx context.Context) (model.Settings, error) {
	var out model.Settings
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE name='settings'").Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		out.DefaultProxy.Mode = "direct"
		return out, nil
	}
	if err != nil {
		return out, err
	}
	err = s.unmarshal("meta:settings", b, &out)
	return out, err
}
func (s *Store) SaveSettings(ctx context.Context, v model.Settings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	b, err := s.marshal("meta:settings", v)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	_, err = s.db.ExecContext(ctx, "INSERT INTO meta(name,value) VALUES('settings',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", b)
	return err
}

type adminHash struct {
	Salt   []byte `json:"salt"`
	Digest []byte `json:"digest"`
}

func (s *Store) SetAdmin(ctx context.Context, pass string) error {
	if len(pass) == 0 || len(pass) > 1024 {
		return errors.New("管理员密码不能为空且不超过 1024 字节")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	digest := argon2.IDKey([]byte(pass), salt, 2, 64*1024, 1, 32)
	defer clear(digest)
	b, err := s.marshal("meta:admin", adminHash{Salt: salt, Digest: digest})
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	res, err := s.db.ExecContext(ctx, "INSERT INTO meta(name,value) VALUES('admin',?) ON CONFLICT(name) DO NOTHING", b)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAlreadyInitialized
	}
	return nil
}
func (s *Store) HasAdmin(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM meta WHERE name='admin'").Scan(&n)
	return n == 1, err
}
func (s *Store) CheckAdmin(ctx context.Context, pass string) bool {
	if len(pass) > 1024 {
		return false
	}
	var b []byte
	if err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE name='admin'").Scan(&b); err != nil {
		return false
	}
	var h adminHash
	if s.unmarshal("meta:admin", b, &h) != nil || len(h.Salt) != 16 || len(h.Digest) != 32 {
		return false
	}
	d := argon2.IDKey([]byte(pass), h.Salt, 2, 64*1024, 1, 32)
	defer clear(d)
	return subtle.ConstantTimeCompare(d, h.Digest) == 1
}
func (s *Store) PutCredential(ctx context.Context, id string, c model.Credential) error {
	if id == "" || c.Kind == "" || c.Hash == "" {
		return errors.New("凭据不完整")
	}
	b, err := s.marshal("credential:"+id, c)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	_, err = s.db.ExecContext(ctx, "INSERT INTO credentials(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value", id, b)
	return err
}
func (s *Store) Credential(ctx context.Context, id string) (model.Credential, error) {
	var c model.Credential
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM credentials WHERE id=?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	err = s.unmarshal("credential:"+id, b, &c)
	return c, err
}

func (s *Store) DeleteCredential(ctx context.Context, id string) error {
	s.write.Lock()
	defer s.write.Unlock()
	_, err := s.db.ExecContext(ctx, "DELETE FROM credentials WHERE id=?", id)
	return err
}

// ConsumeCredential removes a one-use credential in the same transaction that
// reads it, so simultaneous link redemption cannot authorize two sessions.
func (s *Store) ConsumeCredential(ctx context.Context, id string) (model.Credential, error) {
	return s.ConsumeCredentialIf(ctx, id, func(model.Credential) error { return nil })
}

// ConsumeCredentialIf validates and removes a one-use credential under the same
// transaction. A rejected proof leaves the credential available to its owner.
// The callback must not call Store methods while it holds the connection.
func (s *Store) ConsumeCredentialIf(ctx context.Context, id string, validate func(model.Credential) error) (model.Credential, error) {
	var c model.Credential
	if validate == nil {
		return c, errors.New("凭据校验操作缺失")
	}
	s.write.Lock()
	defer s.write.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	var b []byte
	if err = tx.QueryRowContext(ctx, "SELECT value FROM credentials WHERE id=?", id).Scan(&b); errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	} else if err != nil {
		return c, err
	}
	if err = s.unmarshal("credential:"+id, b, &c); err != nil {
		return c, err
	}
	if err = validate(c); err != nil {
		return model.Credential{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM credentials WHERE id=?", id); err != nil {
		return c, err
	}
	if err = tx.Commit(); err != nil {
		return model.Credential{}, err
	}
	return c, nil
}
func (s *Store) AppendAudit(ctx context.Context, a model.Audit) error {
	if a.Time.IsZero() {
		a.Time = time.Now().UTC()
	}
	a.ID = 0
	b, err := s.marshal("audit:"+a.AccountID, a)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	_, err = s.db.ExecContext(ctx, "INSERT INTO audit(account_id,value) VALUES(?,?)", a.AccountID, b)
	return err
}
func (s *Store) Audits(ctx context.Context, accountID string, limit int) ([]model.Audit, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := "SELECT id,account_id,value FROM audit"
	args := []any{}
	if accountID != "" {
		query += " WHERE account_id=?"
		args = append(args, accountID)
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Audit{}
	for rows.Next() {
		var id int64
		var account string
		var b []byte
		if err = rows.Scan(&id, &account, &b); err != nil {
			return nil, err
		}
		var a model.Audit
		if err = s.unmarshal("audit:"+account, b, &a); err != nil {
			return nil, err
		}
		a.ID = id
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) Backup(ctx context.Context) (string, error) {
	s.write.Lock()
	defer s.write.Unlock()
	return s.backupLocked(ctx)
}

func (s *Store) backupLocked(ctx context.Context) (string, error) {
	base := filepath.Join(s.dir, "backups")
	if err := privateDir(base); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(base, "backup-"+time.Now().UTC().Format("20060102T150405")+"-")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	dbPath := filepath.Join(dir, databaseName)
	_, err = s.db.ExecContext(ctx, "VACUUM INTO '"+strings.ReplaceAll(dbPath, "'", "''")+"'")
	if err != nil {
		return "", fmt.Errorf("备份数据库失败: %w", err)
	}
	if err = os.Chmod(dbPath, 0600); err != nil {
		return "", err
	}
	if err = writePrivateExclusive(filepath.Join(dir, keyName), s.key); err != nil {
		return "", err
	}
	ok = true
	return dir, nil
}

func (s *Store) Snapshot(ctx context.Context, mode string) (model.Snapshot, error) {
	out := model.Snapshot{Schema: model.SchemaVersion, Mode: mode, CreatedAt: time.Now().UTC(), Accounts: []model.Account{}}
	if mode != "full" && mode != "config" {
		return out, errors.New("导出模式应为 full 或 config")
	}
	s.write.Lock()
	defer s.write.Unlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var b []byte
	err = tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE name='settings'").Scan(&b)
	if err == nil {
		if err = s.unmarshal("meta:settings", b, &out.Settings); err != nil {
			return out, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,value FROM accounts ORDER BY id")
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var id string
		var b []byte
		if err = rows.Scan(&id, &b); err != nil {
			rows.Close()
			return out, err
		}
		var a model.Account
		if err = s.unmarshal("account:"+id, b, &a); err != nil {
			rows.Close()
			return out, err
		}
		if mode == "config" {
			a.Session = ""
			a.SessionExpires = time.Time{}
			a.Password = ""
			a.RememberPassword = false
			a.Proxy.Password = ""
			a.LoginAttempts = nil
			a.LoginBlockedUntil = time.Time{}
			a.Gadget = a.Gadget.ConfigOnly()
			for i := range a.SSHHosts {
				a.SSHHosts[i].PrivateKey = ""
				a.SSHHosts[i].HasPrivateKey = false
				a.SSHHosts[i].PendingFingerprint = ""
			}
		}
		out.Accounts = append(out.Accounts, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if mode == "config" {
		out.Settings.DefaultProxy.Password = ""
		out.Settings.BarkURL = ""
	}
	return out, tx.Commit()
}

func (s *Store) Restore(ctx context.Context, v model.Snapshot) error {
	prepared, err := s.prepareRestore(v)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	return s.restoreLocked(ctx, prepared)
}

// RestoreWithBackup keeps writers paused from the backup through the final
// transaction, so the backup contains the exact state replaced by the import.
// Callers must stop active workers before invoking it and reload them afterward.
func (s *Store) RestoreWithBackup(ctx context.Context, v model.Snapshot) (string, error) {
	prepared, err := s.prepareRestore(v)
	if err != nil {
		return "", err
	}
	s.write.Lock()
	defer s.write.Unlock()
	backup, err := s.backupLocked(ctx)
	if err != nil {
		return "", err
	}
	return backup, s.restoreLocked(ctx, prepared)
}

type preparedRestore struct {
	settings []byte
	accounts map[string][]byte
}

func (s *Store) prepareRestore(v model.Snapshot) (preparedRestore, error) {
	var prepared preparedRestore
	if err := ValidateSnapshot(v); err != nil {
		return prepared, err
	}
	v.Settings.GlobalAutoApprove = false
	settings, err := s.marshal("meta:settings", v.Settings)
	if err != nil {
		return prepared, err
	}
	encoded := make(map[string][]byte, len(v.Accounts))
	for _, a := range v.Accounts {
		a.AutoApprove = false
		a.Gadget.Autostart = false
		a.SSHHosts = append([]model.SSHHost(nil), a.SSHHosts...)
		for i := range a.SSHHosts {
			a.SSHHosts[i].PendingFingerprint = ""
		}
		a.LoginAttempts = nil
		a.LoginBlockedUntil = time.Time{}
		if !a.RememberPassword {
			a.Password = ""
		}
		a.VMs = append([]model.VM(nil), a.VMs...)
		for i := range a.VMs {
			a.VMs[i].AutoApprove = false
		}
		a.UpdatedAt = time.Now().UTC()
		b, err := s.marshal("account:"+a.ID, a)
		if err != nil {
			return prepared, err
		}
		encoded[a.ID] = b
	}
	return preparedRestore{settings: settings, accounts: encoded}, nil
}

func (s *Store) restoreLocked(ctx context.Context, prepared preparedRestore) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{"DELETE FROM accounts", "DELETE FROM credentials", "DELETE FROM meta WHERE name='admin'"} {
		if _, err = tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO meta(name,value) VALUES('settings',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", prepared.settings); err != nil {
		return err
	}
	for id, b := range prepared.accounts {
		if _, err = tx.ExecContext(ctx, "INSERT INTO accounts(id,value) VALUES(?,?)", id, b); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func ValidateSnapshot(v model.Snapshot) error {
	if v.Schema != model.SchemaVersion {
		return fmt.Errorf("bundle schema %d 不受支持，当前为 %d", v.Schema, model.SchemaVersion)
	}
	if v.Mode != "full" && v.Mode != "config" {
		return errors.New("bundle 模式无效")
	}
	if len(v.Accounts) > 1000 {
		return errors.New("bundle 账号数量超限")
	}
	if err := v.Settings.Validate(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, a := range v.Accounts {
		if err := a.Validate(); err != nil {
			return err
		}
		if seen[a.ID] {
			return errors.New("bundle 包含重复账号标识")
		}
		seen[a.ID] = true
		if v.Mode == "config" && (a.Session != "" || a.Password != "" || a.Proxy.Password != "") {
			return errors.New("仅配置 bundle 不应包含账号会话或密码")
		}
		if v.Mode == "config" {
			if len(a.Gadget.Pairing) > 0 || len(a.Gadget.Identity) > 0 || a.Gadget.SDKToken != "" {
				return errors.New("仅配置 bundle 不应包含 Gadget 配对材料")
			}
			for _, h := range a.SSHHosts {
				if h.PrivateKey != "" {
					return errors.New("仅配置 bundle 不应包含 SSH 私钥")
				}
			}
		}
	}
	if v.Mode == "config" && (v.Settings.DefaultProxy.Password != "" || v.Settings.BarkURL != "") {
		return errors.New("仅配置 bundle 不应包含全局敏感配置")
	}
	return nil
}

// RandomID returns an unpredictable identifier for records created by the UI.
func RandomID() (string, error) {
	b := make([]byte, 18)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
