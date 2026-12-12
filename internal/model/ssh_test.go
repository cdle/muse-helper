package model

import "testing"

func TestSSHPolicyAndPublicProjection(t *testing.T) {
	host := SSHHost{ID: "fixture", Name: "测试主机", Address: "127.0.0.1", Port: 22, User: "fixture", TimeoutSeconds: 15, AllowedCommands: DefaultSSHCommands(), PrivateKey: "fixture-private-material"}
	if err := host.Validate(); err != nil || !host.Allows("whoami") || host.Allows("whoami\nwhoami") || host.Allows("cat /etc/shadow") {
		t.Fatal("default read-only command policy failed", err)
	}
	public := host.Public()
	public.AllowedCommands[0] = "fixture"
	if public.PrivateKey != "" || !public.HasPrivateKey || host.AllowedCommands[0] == "fixture" {
		t.Fatal("public host exposed private material or aliased command policy")
	}
	host.AllowedCommands = []string{"find . -exec sh {} \\;"}
	if err := host.Validate(); err == nil || host.Allows("find . -exec sh {} \\;") {
		t.Fatal("arbitrary command entered a read-only whitelist")
	}
	host.AllowAnyCommand = true
	if !host.Allows("echo fixture") || host.Allows("echo\x00fixture") {
		t.Fatal("explicit arbitrary-command policy failed")
	}
}
