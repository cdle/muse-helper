package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/store"
)

func fixture() model.Snapshot {
	return model.Snapshot{Schema: model.SchemaVersion, Mode: "full", CreatedAt: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC), Settings: model.Settings{GlobalAutoApprove: true, DefaultProxy: model.Proxy{Mode: "direct"}}, Accounts: []model.Account{{ID: "test-account", Alias: "测试账号", Contact: "public-fixture@example.invalid", Enabled: true, AutoApprove: true, Session: "public-session-fixture", Policy: model.DefaultPolicy(), Proxy: model.Proxy{Mode: "http", Address: "127.0.0.1:18080", Password: "public-proxy-fixture"}, VMs: []model.VM{{ID: "vm-fixture", Enabled: true, AutoApprove: true}}}}}
}
func TestBundleAuthenticationAndVersion(t *testing.T) {
	snap := fixture()
	pass := "public-migration-fixture"
	a, err := Seal(snap, pass)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(snap, pass)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("迁移密文未随机化")
	}
	if bytes.Contains(a, []byte(snap.Accounts[0].Session)) || bytes.Contains(a, []byte(snap.Accounts[0].Proxy.Password)) {
		t.Fatal("bundle 包含明文敏感配置")
	}
	got, err := Open(a, pass)
	if err != nil {
		t.Fatal(err)
	}
	if got.Accounts[0].Session != snap.Accounts[0].Session {
		t.Fatal("完整迁移丢失会话")
	}
	if _, err = Open(a, "wrong-public-fixture"); err == nil {
		t.Fatal("错误口令未拒绝")
	}
	var envelope envelope
	if err = json.Unmarshal(a, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Ciphertext[len(envelope.Ciphertext)-1] ^= 1
	tampered, _ := json.Marshal(envelope)
	if _, err = Open(tampered, pass); err == nil {
		t.Fatal("篡改未拒绝")
	}
	envelope.Schema++
	tampered, _ = json.Marshal(envelope)
	if _, err = Open(tampered, pass); err == nil {
		t.Fatal("未知 schema 未拒绝")
	}
	if _, err = Open(bytes.Repeat([]byte{'x'}, MaxSize+1), pass); err == nil {
		t.Fatal("超大 bundle 未拒绝")
	}
}
func TestBundleImportBackupAndVMProxyPause(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := fixture().Accounts[0]
	old.ID = "existing-account"
	if err = s.SaveAccount(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err = s.PutCredential(ctx, "public-credential", model.Credential{Kind: "mcp", Hash: "public-hash"}); err != nil {
		t.Fatal(err)
	}
	pass := "public-migration-fixture"
	data, err := Seal(fixture(), pass)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Import(ctx, s, data, pass, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.BackupPath == "" || len(result.Warnings) < 2 || result.Accounts != 1 {
		t.Fatal("导入结果不完整")
	}
	if _, err = os.Stat(filepath.Join(result.BackupPath, "master.key")); err != nil {
		t.Fatal(err)
	}
	backup, err := store.Open(result.BackupPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = backup.Account(ctx, old.ID); err != nil {
		t.Fatal("导入前备份缺少原账号")
	}
	backup.Close()
	a, err := s.Account(ctx, "test-account")
	if err != nil {
		t.Fatal(err)
	}
	if a.Enabled || a.AutoApprove || a.VMs[0].AutoApprove {
		t.Fatal("VM 回环代理未暂停")
	}
	if a.Proxy.Address != "127.0.0.1:18080" {
		t.Fatal("回环配置应保留供用户修改")
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !settings.VMMode || settings.GlobalAutoApprove {
		t.Fatal("VM 导入安全开关无效")
	}
	if _, err = s.Credential(ctx, "public-credential"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("MCP 凭据未撤销")
	}
	if _, err = s.Account(ctx, old.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("导入未完整替换账号")
	}
}
func TestBundleConfigStripsSecrets(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := fixture().Accounts[0]
	a.RememberPassword = true
	a.Password = "public-password-fixture"
	if err = s.SaveAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	settings := fixture().Settings
	settings.DefaultProxy.Password = "public-global-fixture"
	settings.BarkURL = "https://push.example.invalid/public-fixture"
	if err = s.SaveSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	pass := "public-migration-fixture"
	data, err := Export(ctx, s, "config", pass)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := Open(data, pass)
	if err != nil {
		t.Fatal(err)
	}
	a = snapshot.Accounts[0]
	if a.Session != "" || a.Password != "" || a.Proxy.Password != "" || a.RememberPassword || snapshot.Settings.DefaultProxy.Password != "" || snapshot.Settings.BarkURL != "" {
		t.Fatal("仅配置迁移泄露敏感字段")
	}
	bad := fixture()
	bad.Mode = "config"
	if _, err = Seal(bad, pass); err == nil {
		t.Fatal("伪装为仅配置的敏感数据未拒绝")
	}
}
func TestInvalidBundleDoesNotBackupOrMutate(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SaveAccount(ctx, fixture().Accounts[0]); err != nil {
		t.Fatal(err)
	}
	data, err := Seal(fixture(), "public-migration-fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Import(ctx, s, data, "wrong-public-fixture", false); err == nil {
		t.Fatal("错误口令导入未拒绝")
	}
	if _, err = s.Account(ctx, "test-account"); err != nil {
		t.Fatal("失败导入破坏原数据")
	}
	if _, err = os.Stat(filepath.Join(s.Dir(), "backups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("无效导入不应产生备份")
	}
}
