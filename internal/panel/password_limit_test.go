package panel

import "testing"

func TestAdminPasswordAcceptsSingleCharacter(t *testing.T) {
	c, backend := client(t)
	if w := c.request("POST", "/api/setup", `{"password":""}`, "", true); w.Code != 400 {
		t.Fatalf("empty administrator password accepted: %d %s", w.Code, w.Body.String())
	}
	if w := c.request("POST", "/api/setup", `{"password":"x"}`, "http://127.0.0.1:8080", true); w.Code != 200 {
		t.Fatalf("single-character administrator password rejected: %d %s", w.Code, w.Body.String())
	}
	if !backend.admin {
		t.Fatal("password setup did not reach the backend")
	}
}
