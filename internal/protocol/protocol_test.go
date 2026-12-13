package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func TestNoiseFixedVector(t *testing.T) {
	b, e := os.ReadFile("../../testdata/noise-xx.txt")
	if e != nil {
		t.Fatal(e)
	}
	v := map[string]string{}
	vector := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, l := range strings.Split(vector, "\n") {
		p := strings.SplitN(l, "=", 2)
		if len(p) == 2 {
			v[p[0]] = p[1]
		}
	}
	a, e := NewXX(true, unhex(v["init_static"]), bytes.NewReader(unhex(v["gen_init_ephemeral"])))
	if e != nil {
		t.Fatal(e)
	}
	z, e := NewXX(false, unhex(v["resp_static"]), bytes.NewReader(unhex(v["gen_resp_ephemeral"])))
	if e != nil {
		t.Fatal(e)
	}
	for i, k := range []string{"msg_0_ciphertext", "msg_1_ciphertext", "msg_2_ciphertext"} {
		sender, receiver := a, z
		if i == 1 {
			sender, receiver = z, a
		}
		msg, e := sender.Write(nil)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(msg, unhex(v[k])) {
			t.Fatalf("handshake %d differs from independent vector", i)
		}
		if _, e = receiver.Read(msg); e != nil {
			t.Fatal(e)
		}
	}
	at, e := a.Split()
	if e != nil {
		t.Fatal(e)
	}
	zt, e := z.Split()
	if e != nil {
		t.Fatal(e)
	}
	for i, k := range []string{"msg_3_ciphertext", "msg_4_ciphertext"} {
		s, r := at, zt
		p := "msg_3_payload"
		if i == 1 {
			s, r = zt, at
			p = "msg_4_payload"
		}
		c, e := s.Seal(unhex(v[p]))
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(c, unhex(v[k])) {
			t.Fatal("transport differs from vector")
		}
		b, e := r.Open(c)
		if e != nil || !bytes.Equal(b, unhex(v[p])) {
			t.Fatal("transport decrypt")
		}
	}
	bad, _ := at.Seal([]byte("mock"))
	bad[len(bad)-1] ^= 1
	if _, e := zt.Open(bad); e == nil {
		t.Fatal("tamper accepted")
	}
}
func TestPasswordIndependentVector(t *testing.T) {
	var v struct {
		PublicKey string `json:"public_key"`
		Random    string
		InputText string `json:"input_text"`
		Timestamp int64
		KeyID     byte `json:"key_id"`
		Envelope  string
	}
	b, e := os.ReadFile("../../testdata/envelope.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	got, e := PasswordEnvelope(v.InputText, unhex(v.PublicKey), v.KeyID, v.Timestamp, bytes.NewReader(unhex(v.Random)))
	if e != nil {
		t.Fatal(e)
	}
	if got != v.Envelope {
		t.Fatalf("envelope differs from Python libsodium/AESGCM reference: generated length %d, expected length %d, phrase length %d", len(got), len(v.Envelope), len(v.InputText))
	}
	if _, e := PasswordEnvelope("fake", []byte{0}, 1, 1, nil); e == nil {
		t.Fatal("short public key accepted")
	}
}
func TestWireFixedVectorAndFragmentation(t *testing.T) {
	p := MockProfile()
	r := RPC{ID: 7, Service: "sentinel", Method: "GET", Path: "/approvals"}
	b := EncodeRPC(p, r)
	if hex.EncodeToString(b) != "0807120873656e74696e656c1a130a03474554120a2f617070726f76616c732200" {
		t.Fatalf("wire vector mismatch: %x", b)
	}
	packed := Pack(b)
	d := Decoder{}
	var frames [][]byte
	for _, v := range packed {
		f, e := d.Feed([]byte{v})
		if e != nil {
			t.Fatal(e)
		}
		frames = append(frames, f...)
	}
	if len(frames) != 1 {
		t.Fatal("fragment assembly")
	}
	got, e := DecodeRPC(p, frames[0])
	if e != nil || got.ID != 7 || got.Path != r.Path {
		t.Fatal("decode")
	}
	for _, bad := range [][]byte{{0}, {0x0a, 0xff}, {0x0f}, {0x80}} {
		if _, e := Parse(bad); e == nil {
			t.Fatalf("bad protobuf accepted %x", bad)
		}
	}
	if _, e := new(Decoder).Feed([]byte{0xff, 0xff, 0xff, 0xff}); e == nil {
		t.Fatal("oversized frame accepted")
	}
}
