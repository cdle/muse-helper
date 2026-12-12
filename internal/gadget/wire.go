// Home Link wire structures follow Meta Platforms, Inc. and affiliates'
// muse-gadget-sdk (Apache-2.0). See THIRD_PARTY_NOTICES.md for the pinned source.
package gadget

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"muse-helper/internal/protocol"
)

const maxControlMessage = 256<<10 - 4
const chunkPayload = 65489

var errWire = errors.New("Gadget 控制协议无效")

type serviceFrame struct {
	stream uint64
	kind   int // request=2, response=3, body chunk=4, reset=5
	status int
	body   []byte
	end    bool
}

func requestEnvelope() []byte {
	request := append(protocol.Bytes(1, []byte("POST")), protocol.Bytes(2, []byte("/api/gadget/control"))...)
	frame := append(protocol.Uint(1, 1), protocol.Bytes(2, request)...)
	return append(protocol.Uint(1, 6), protocol.Bytes(2, frame)...)
}

func bodyEnvelope(body []byte) []byte {
	var chunk []byte
	if len(body) != 0 {
		chunk = protocol.Bytes(1, body)
	}
	frame := append(protocol.Uint(1, 1), protocol.Bytes(4, chunk)...)
	return append(protocol.Uint(1, 6), protocol.Bytes(2, frame)...)
}

func decodeService(data []byte) (serviceFrame, error) {
	var result serviceFrame
	f, err := protocol.Parse(data)
	if err != nil {
		return result, errWire
	}
	var payload []byte
	for _, v := range f {
		if v.Number == 1 {
			if v.Wire != 2 || payload != nil {
				return result, errWire
			}
			payload = v.Bytes
		}
	}
	if len(payload) == 0 {
		return result, errWire
	}
	f, err = protocol.Parse(payload)
	if err != nil {
		return result, errWire
	}
	var value []byte
	for _, v := range f {
		if v.Number == 1 {
			if v.Wire != 0 || v.Int == 0 {
				return result, errWire
			}
			result.stream = v.Int
		} else if v.Number >= 2 && v.Number <= 5 {
			if v.Wire != 2 || result.kind != 0 {
				return result, errWire
			}
			result.kind, value = v.Number, v.Bytes
		}
	}
	if result.stream == 0 || result.kind < 3 {
		return result, errWire
	}
	f, err = protocol.Parse(value)
	if err != nil {
		return result, errWire
	}
	for _, v := range f {
		switch {
		case result.kind == 3 && v.Number == 1:
			if v.Wire != 0 || v.Int > 599 {
				return result, errWire
			}
			result.status = int(v.Int)
		case result.kind == 3 && v.Number == 3 || result.kind == 4 && v.Number == 1:
			if v.Wire != 2 {
				return result, errWire
			}
			result.body = v.Bytes
		case result.kind == 3 && v.Number == 4 || result.kind == 4 && v.Number == 2:
			if v.Wire != 0 {
				return result, errWire
			}
			result.end = v.Int != 0
		}
	}
	return result, nil
}

func frameChunks(data []byte) ([][]byte, error) {
	if len(data) > protocol.MaxFrame {
		return nil, errWire
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	total := max(1, (len(data)+chunkPayload-1)/chunkPayload)
	result := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		b := protocol.Uint(1, binary.LittleEndian.Uint64(id[:]))
		if i != 0 {
			b = append(b, protocol.Uint(2, uint64(i))...)
		}
		b = append(b, protocol.Uint(3, uint64(total))...)
		payload := data[i*chunkPayload : min(len(data), (i+1)*chunkPayload)]
		if len(payload) != 0 {
			b = append(b, protocol.Bytes(4, payload)...)
		}
		result = append(result, b)
	}
	return result, nil
}

type assembly struct {
	chunks map[uint64][]byte
	total  uint64
	size   int
	at     time.Time
}

type chunkDecoder struct{ pending map[uint64]*assembly }

func (d *chunkDecoder) feed(data []byte) ([]byte, error) {
	f, err := protocol.Parse(data)
	if err != nil {
		return nil, errWire
	}
	var id, index uint64
	total := uint64(1)
	var payload []byte
	for _, v := range f {
		switch v.Number {
		case 1, 2, 3:
			if v.Wire != 0 {
				return nil, errWire
			}
			switch v.Number {
			case 1:
				id = v.Int
			case 2:
				index = v.Int
			case 3:
				total = v.Int
			}
		case 4:
			if v.Wire != 2 {
				return nil, errWire
			}
			payload = v.Bytes
		}
	}
	if total == 0 || total > 256 || index >= total || len(payload) > chunkPayload {
		return nil, errWire
	}
	if d.pending == nil {
		d.pending = map[uint64]*assembly{}
	}
	for key, value := range d.pending {
		if time.Since(value.at) > time.Minute {
			delete(d.pending, key)
		}
	}
	a := d.pending[id]
	if total == 1 {
		if a != nil {
			return nil, errWire
		}
		return append([]byte{}, payload...), nil
	}
	if a == nil {
		if len(d.pending) >= 16 {
			return nil, errWire
		}
		a = &assembly{chunks: map[uint64][]byte{}, total: total, at: time.Now()}
		d.pending[id] = a
	}
	if _, ok := a.chunks[index]; ok || a.total != total || a.size+len(payload) > protocol.MaxFrame {
		return nil, errWire
	}
	a.chunks[index] = payload
	a.size += len(payload)
	if len(a.chunks) != int(total) {
		return nil, nil
	}
	result := make([]byte, 0, a.size)
	for i := uint64(0); i < total; i++ {
		result = append(result, a.chunks[i]...)
	}
	delete(d.pending, id)
	return result, nil
}

func encodeMessage(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxControlMessage {
		return nil, errWire
	}
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
	return append(out, data...), nil
}

type messageDecoder struct{ buf []byte }

func (d *messageDecoder) feed(body []byte) ([]json.RawMessage, error) {
	if len(d.buf)+len(body) > 4<<20 {
		return nil, errWire
	}
	d.buf = append(d.buf, body...)
	out := []json.RawMessage{}
	for len(d.buf) >= 4 {
		size := int(binary.LittleEndian.Uint32(d.buf))
		if size == 0 {
			d.buf = d.buf[4:]
			continue
		}
		if size > maxControlMessage {
			return nil, errWire
		}
		if len(d.buf) < size+4 {
			break
		}
		value := append(json.RawMessage(nil), d.buf[4:size+4]...)
		if !utf8.Valid(value) || !json.Valid(value) || value[0] != '{' {
			return nil, errWire
		}
		out = append(out, value)
		d.buf = d.buf[size+4:]
	}
	return out, nil
}
