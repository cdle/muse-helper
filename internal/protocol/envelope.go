package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strconv"

	"golang.org/x/crypto/nacl/box"
)

// PasswordEnvelope implements the audited #PWD_BROWSER:5 envelope.
// Layout assumption is explicit: 1 | keyID | uint16LE(sealed length) |
// sealed 32-byte AES key | GCM tag | GCM ciphertext. Confirm against Muse.
func PasswordEnvelope(password string, publicKey []byte, keyID byte, timestamp int64, random io.Reader) (string, error) {
	if len(publicKey) != 32 {
		return "", errors.New("password public key must be 32 bytes")
	}
	if random == nil {
		random = rand.Reader
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(random, key); err != nil {
		return "", err
	}
	var pub [32]byte
	copy(pub[:], publicKey)
	sealed, err := box.SealAnonymous(nil, key, &pub, random)
	if err != nil {
		return "", err
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	ts := strconv.FormatInt(timestamp, 10)
	ct := g.Seal(nil, make([]byte, 12), []byte(password), []byte(ts))
	out := []byte{1, keyID, 0, 0}
	binary.LittleEndian.PutUint16(out[2:], uint16(len(sealed)))
	out = append(out, sealed...)
	out = append(out, ct[len(ct)-16:]...)
	out = append(out, ct[:len(ct)-16]...)
	clear(key)
	return "#PWD_BROWSER:5:" + ts + ":" + base64.StdEncoding.EncodeToString(out), nil
}
