// Package protocol implements the wire primitives described in the local audit.
// No implementation from the audited application is used.
package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const NoiseName = "Noise_XX_25519_AESGCM_SHA256"

type cipherState struct {
	key   []byte
	nonce uint64
}

func (c *cipherState) crypt(encrypt bool, ad, data []byte) ([]byte, error) {
	if c.key == nil {
		return append([]byte(nil), data...), nil
	}
	if c.nonce == ^uint64(0) {
		return nil, errors.New("Noise nonce exhausted")
	}
	b, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	// Noise AESGCM: four zero bytes followed by a big-endian uint64.
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], c.nonce)
	var out []byte
	if encrypt {
		out = a.Seal(nil, n, data, ad)
	} else {
		out, err = a.Open(nil, n, data, ad)
	}
	if err == nil {
		c.nonce++
	}
	return out, err
}

func kdf(key, input []byte, n int) [][]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(input)
	temp := mac.Sum(nil)
	out := make([][]byte, n)
	var prev []byte
	for i := range out {
		m := hmac.New(sha256.New, temp)
		m.Write(prev)
		m.Write([]byte{byte(i + 1)})
		prev = m.Sum(nil)
		out[i] = prev
	}
	return out
}

// XX is a single-use Noise XX handshake. A failed handshake must be discarded.
type XX struct {
	initiator bool
	step      int
	s, e      *ecdh.PrivateKey
	rs, re    *ecdh.PublicKey
	h, ck     []byte
	c         cipherState
	random    io.Reader
}

func NewXX(initiator bool, static []byte, random io.Reader) (*XX, error) {
	if random == nil {
		random = rand.Reader
	}
	var s *ecdh.PrivateKey
	var err error
	if static == nil {
		static = make([]byte, 32)
		_, err = io.ReadFull(random, static)
	}
	if err == nil {
		s, err = ecdh.X25519().NewPrivateKey(static)
	}
	if err != nil {
		return nil, err
	}
	h := make([]byte, 32)
	if len(NoiseName) <= 32 {
		copy(h, NoiseName)
	} else {
		sum := sha256.Sum256([]byte(NoiseName))
		copy(h, sum[:])
	}
	x := &XX{initiator: initiator, s: s, h: h, ck: append([]byte(nil), h...), random: random}
	x.mixHash(nil) // empty prologue
	return x, nil
}
func (x *XX) mixHash(v []byte) { h := sha256.New(); h.Write(x.h); h.Write(v); x.h = h.Sum(nil) }
func (x *XX) mixKey(a *ecdh.PrivateKey, b *ecdh.PublicKey) error {
	if a == nil || b == nil {
		return errors.New("Noise missing key")
	}
	d, err := a.ECDH(b)
	if err != nil {
		return err
	}
	v := kdf(x.ck, d, 2)
	x.ck = v[0]
	x.c = cipherState{key: v[1]}
	return nil
}
func (x *XX) enc(v []byte) ([]byte, error) {
	out, err := x.c.crypt(true, x.h, v)
	if err == nil {
		x.mixHash(out)
	}
	return out, err
}
func (x *XX) dec(v []byte) ([]byte, error) {
	out, err := x.c.crypt(false, x.h, v)
	if err == nil {
		x.mixHash(v)
	}
	return out, err
}
func (x *XX) emitEphemeral() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(x.random, key); err != nil {
		return nil, err
	}
	var err error
	x.e, err = ecdh.X25519().NewPrivateKey(key)
	clear(key)
	if err != nil {
		return nil, err
	}
	b := x.e.PublicKey().Bytes()
	x.mixHash(b)
	return b, nil
}
func (x *XX) readEphemeral(b []byte) error {
	var err error
	x.re, err = ecdh.X25519().NewPublicKey(b)
	if err == nil {
		x.mixHash(b)
	}
	return err
}

func (x *XX) Write(payload []byte) ([]byte, error) {
	if len(payload) > 65500 {
		return nil, errors.New("Noise payload too large")
	}
	var out []byte
	var err error
	switch {
	case x.initiator && x.step == 0:
		out, err = x.emitEphemeral()
	case !x.initiator && x.step == 1:
		out, err = x.emitEphemeral()
		if err == nil {
			err = x.mixKey(x.e, x.re)
		}
		if err == nil {
			var b []byte
			b, err = x.enc(x.s.PublicKey().Bytes())
			out = append(out, b...)
		}
		if err == nil {
			err = x.mixKey(x.s, x.re)
		}
	case x.initiator && x.step == 2:
		out, err = x.enc(x.s.PublicKey().Bytes())
		if err == nil {
			err = x.mixKey(x.s, x.re)
		}
	default:
		return nil, errors.New("Noise invalid write sequence")
	}
	if err != nil {
		return nil, err
	}
	p, err := x.enc(payload)
	if err != nil {
		return nil, err
	}
	x.step++
	return append(out, p...), nil
}
func (x *XX) Read(msg []byte) ([]byte, error) {
	var err error
	switch {
	case !x.initiator && x.step == 0:
		if len(msg) < 32 {
			return nil, io.ErrUnexpectedEOF
		}
		err = x.readEphemeral(msg[:32])
		msg = msg[32:]
	case x.initiator && x.step == 1:
		if len(msg) < 96 {
			return nil, io.ErrUnexpectedEOF
		}
		err = x.readEphemeral(msg[:32])
		msg = msg[32:]
		if err == nil {
			err = x.mixKey(x.e, x.re)
		}
		if err == nil {
			var b []byte
			b, err = x.dec(msg[:48])
			if err == nil {
				x.rs, err = ecdh.X25519().NewPublicKey(b)
			}
		}
		msg = msg[48:]
		if err == nil {
			err = x.mixKey(x.e, x.rs)
		}
	case !x.initiator && x.step == 2:
		if len(msg) < 64 {
			return nil, io.ErrUnexpectedEOF
		}
		var b []byte
		b, err = x.dec(msg[:48])
		msg = msg[48:]
		if err == nil {
			x.rs, err = ecdh.X25519().NewPublicKey(b)
		}
		if err == nil {
			err = x.mixKey(x.e, x.rs)
		}
	default:
		return nil, errors.New("Noise invalid read sequence")
	}
	if err != nil {
		return nil, err
	}
	p, err := x.dec(msg)
	if err != nil {
		return nil, err
	}
	x.step++
	return p, nil
}

// Transport is ordered; callers serialize reads and writes separately.
type Transport struct{ send, recv cipherState }

func (x *XX) Split() (*Transport, error) {
	if x.step != 3 {
		return nil, errors.New("Noise incomplete handshake")
	}
	v := kdf(x.ck, nil, 2)
	t := &Transport{send: cipherState{key: v[0]}, recv: cipherState{key: v[1]}}
	if !x.initiator {
		t.send, t.recv = t.recv, t.send
	}
	return t, nil
}
func (t *Transport) Seal(b []byte) ([]byte, error) { return t.send.crypt(true, nil, b) }
func (t *Transport) Open(b []byte) ([]byte, error) { return t.recv.crypt(false, nil, b) }
func (x *XX) Hash() []byte                         { return append([]byte(nil), x.h...) }
