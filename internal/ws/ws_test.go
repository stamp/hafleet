package ws_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/ws"
	"github.com/stamp/hafleet/internal/ws/wstest"
)

func TestEchoFragmentsPingClose(t *testing.T) {
	big := strings.Repeat("x", 70000) // needs the 64-bit length form
	srv := httptest.NewServer(wstest.Handler(func(c *wstest.ServerConn) {
		var in map[string]any
		if err := c.ReadJSON(&in); err != nil {
			t.Error(err)
			return
		}
		// A ping between fragments must be answered and skipped.
		c.WriteFrame(true, 0x9, []byte("p"))
		c.WriteFrame(false, 0x1, []byte(`{"echo":`))
		c.WriteFrame(true, 0x0, []byte(`"`+in["msg"].(string)+`"}`))
		if op, p, err := c.ReadFrame(); err != nil || op != 0xA || string(p) != "p" {
			t.Errorf("pong = %d %q %v", op, p, err)
		}
		c.WriteJSON(map[string]string{"big": big})
		c.WriteFrame(true, 0x8, nil)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/websocket", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.WriteJSON(map[string]string{"msg": "hej"}); err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if err := c.ReadJSON(&out); err != nil || out["echo"] != "hej" {
		t.Fatalf("echo = %v %v", out, err)
	}
	if err := c.ReadJSON(&out); err != nil || len(out["big"]) != len(big) {
		t.Fatalf("big message: %v", err)
	}
	if _, err := c.ReadMessage(); !errors.Is(err, ws.ErrClosed) {
		t.Fatalf("close: %v", err)
	}
}

func TestHandshakeRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer srv.Close()
	if _, err := ws.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil); err == nil {
		t.Fatal("expected handshake error")
	}
	if _, err := ws.Dial(context.Background(), "ftp://x", nil); err == nil {
		t.Fatal("bad scheme accepted")
	}
}

func TestAcceptKey(t *testing.T) {
	// Example from RFC 6455 section 1.3.
	if got := ws.AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("accept = %q", got)
	}
}
