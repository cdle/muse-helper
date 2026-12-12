package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Field is the small protobuf subset needed by the RPC adapter. Unknown fields
// are preserved by the parser; groups and oversized frames are rejected.
type Field struct {
	Number int
	Wire   int
	Int    uint64
	Bytes  []byte
}

const MaxFrame = 4 << 20

func Uint(n int, v uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(n<<3))
	return binary.AppendUvarint(b, v)
}
func Bytes(n int, v []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(n<<3|2))
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}
func Parse(b []byte) ([]Field, error) {
	if len(b) > MaxFrame {
		return nil, errors.New("protobuf frame too large")
	}
	var out []Field
	for len(b) > 0 {
		t, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("invalid protobuf tag")
		}
		b = b[n:]
		f := Field{Number: int(t >> 3), Wire: int(t & 7)}
		if f.Number < 1 || f.Number > 536870911 {
			return nil, errors.New("invalid protobuf field")
		}
		switch f.Wire {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, errors.New("invalid varint")
			}
			f.Int = v
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, errors.New("truncated fixed64")
			}
			f.Bytes = append([]byte(nil), b[:8]...)
			b = b[8:]
		case 2:
			v, n := binary.Uvarint(b)
			if n <= 0 || v > uint64(len(b)-n) {
				return nil, errors.New("truncated protobuf bytes")
			}
			b = b[n:]
			f.Bytes = append([]byte(nil), b[:int(v)]...)
			b = b[int(v):]
		case 5:
			if len(b) < 4 {
				return nil, errors.New("truncated fixed32")
			}
			f.Bytes = append([]byte(nil), b[:4]...)
			b = b[4:]
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type %d", f.Wire)
		}
		out = append(out, f)
		if len(out) > 65536 {
			return nil, errors.New("too many protobuf fields")
		}
	}
	return out, nil
}

// WireProfile is data, so unaudited field numbers are never hidden constants.
// Built-in mock-v1 is ONLY a local fixture until Muse validates the profile.
type WireProfile struct {
	Name         string `json:"name"`
	Nonce        int    `json:"nonce"`
	ID           int    `json:"id"`
	Service      int    `json:"service"`
	Payload      int    `json:"payload"`
	Method       int    `json:"method"`
	Path         int    `json:"path"`
	Body         int    `json:"body"`
	Status       int    `json:"status"`
	ChunkSize    int    `json:"chunk_size"`
	LengthPrefix string `json:"length_prefix"`
}

func MockProfile() WireProfile {
	return WireProfile{Name: "mock-v1", Nonce: 1, ID: 1, Service: 2, Payload: 3, Method: 1, Path: 2, Body: 4, Status: 5, ChunkSize: 32768, LengthPrefix: "uint32be"}
}
func (p WireProfile) Validate() error {
	if p.Name == "" || p.ChunkSize < 256 || p.ChunkSize > 65500 || p.LengthPrefix != "uint32be" {
		return errors.New("invalid or unsupported wire profile")
	}
	for _, v := range []int{p.Nonce, p.ID, p.Service, p.Payload, p.Method, p.Path, p.Body, p.Status} {
		if v < 1 || v > 536870911 {
			return errors.New("invalid wire field number")
		}
	}
	if p.ID == p.Service || p.ID == p.Payload || p.Service == p.Payload || p.Method == p.Path || p.Method == p.Body || p.Method == p.Status || p.Path == p.Body || p.Path == p.Status || p.Body == p.Status {
		return errors.New("duplicate wire fields")
	}
	return nil
}

type RPC struct {
	ID                    uint64
	Service, Method, Path string
	Body                  []byte
	Status                int
}

func EncodeRPC(p WireProfile, r RPC) []byte {
	inner := Bytes(p.Method, []byte(r.Method))
	inner = append(inner, Bytes(p.Path, []byte(r.Path))...)
	inner = append(inner, Bytes(p.Body, r.Body)...)
	if r.Status != 0 {
		inner = append(inner, Uint(p.Status, uint64(r.Status))...)
	}
	out := Uint(p.ID, r.ID)
	out = append(out, Bytes(p.Service, []byte(r.Service))...)
	return append(out, Bytes(p.Payload, inner)...)
}
func DecodeRPC(p WireProfile, b []byte) (RPC, error) {
	var r RPC
	f, e := Parse(b)
	if e != nil {
		return r, e
	}
	var inner []byte
	for _, v := range f {
		switch v.Number {
		case p.ID:
			r.ID = v.Int
		case p.Service:
			r.Service = string(v.Bytes)
		case p.Payload:
			inner = v.Bytes
		}
	}
	fs, e := Parse(inner)
	if e != nil {
		return r, e
	}
	for _, v := range fs {
		switch v.Number {
		case p.Method:
			r.Method = string(v.Bytes)
		case p.Path:
			r.Path = string(v.Bytes)
		case p.Body:
			r.Body = v.Bytes
		case p.Status:
			r.Status = int(v.Int)
		}
	}
	if r.ID == 0 || r.Service == "" {
		return r, errors.New("incomplete RPC envelope")
	}
	return r, nil
}

func Pack(b []byte) []byte {
	out := make([]byte, 4, len(b)+4)
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

type Decoder struct{ buf []byte }

func (d *Decoder) Feed(b []byte) ([][]byte, error) {
	if len(d.buf)+len(b) > MaxFrame+4 {
		return nil, errors.New("RPC buffer limit")
	}
	d.buf = append(d.buf, b...)
	var out [][]byte
	for len(d.buf) >= 4 {
		n := int(binary.BigEndian.Uint32(d.buf))
		if n > MaxFrame {
			return nil, errors.New("RPC length limit")
		}
		if len(d.buf) < n+4 {
			break
		}
		out = append(out, append([]byte(nil), d.buf[4:n+4]...))
		d.buf = d.buf[n+4:]
	}
	return out, nil
}
