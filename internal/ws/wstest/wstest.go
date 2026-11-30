// Package wstest is a tiny WebSocket server for tests.
package wstest

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"

	"github.com/stamp/hafleet/internal/ws"
)

// ServerConn is the server side of a test connection.
type ServerConn struct {
	c net.Conn
	r *bufio.Reader
}

// Handler upgrades the request and calls fn with the connection.
func Handler(fn func(*ServerConn)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		if r.Header.Get("Upgrade") != "websocket" || key == "" {
			http.Error(w, "not a websocket request", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + ws.AcceptKey(key) + "\r\n\r\n")
		_ = rw.Flush()
		fn(&ServerConn{c: conn, r: rw.Reader})
	})
}

// WriteFrame writes an unmasked server frame.
func (s *ServerConn) WriteFrame(fin bool, op byte, payload []byte) error {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n)) //nolint:gosec // G115: n < 126
	case n <= 0xFFFF:
		hdr = append(hdr, 126, byte(n>>8), byte(n)) //nolint:gosec // G115: n <= 0xFFFF
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n)) //nolint:gosec // G115: n >= 0
		hdr = append(append(hdr, 127), ext[:]...)
	}
	_, err := s.c.Write(append(hdr, payload...))
	return err
}

// WriteJSON sends v as one text frame.
func (s *ServerConn) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.WriteFrame(true, 0x1, b)
}

// ReadFrame reads one (masked) client frame.
func (s *ServerConn) ReadFrame() (op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(s.r, h[:]); err != nil {
		return
	}
	op = h[0] & 0x0F
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(s.r, ext[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(s.r, ext[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if h[1]&0x80 == 0 {
		return 0, nil, errors.New("client frame not masked")
	}
	var mask [4]byte
	if _, err = io.ReadFull(s.r, mask[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(s.r, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return op, payload, nil
}

// ReadJSON reads the next client text frame into v.
func (s *ServerConn) ReadJSON(v any) error {
	for {
		op, p, err := s.ReadFrame()
		if err != nil {
			return err
		}
		if op == 0x8 {
			return io.EOF
		}
		if op == 0x1 {
			return json.Unmarshal(p, v)
		}
	}
}
