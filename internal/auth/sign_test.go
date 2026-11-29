package auth

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"
)

func newReq(t *testing.T, body []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://hafleet.example/api/v1/report", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestSignVerify(t *testing.T) {
	secret := []byte("s3cret")
	body := []byte(`{"a":1}`)
	now := time.Unix(1_800_000_000, 0)

	req := newReq(t, body)
	Sign(req, "host-1", secret, body, now)

	if HostID(req) != "host-1" {
		t.Fatalf("host id = %q", HostID(req))
	}
	if err := Verify(req, secret, body, now.Add(time.Minute)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := Verify(req, secret, []byte(`{"a":2}`), now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered body: got %v", err)
	}
	if err := Verify(req, []byte("other"), body, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong secret: got %v", err)
	}
	if err := Verify(req, secret, body, now.Add(MaxSkew+time.Second)); !errors.Is(err, ErrBadTimestamp) {
		t.Fatalf("old timestamp: got %v", err)
	}
	if err := Verify(req, secret, body, now.Add(-MaxSkew-time.Second)); !errors.Is(err, ErrBadTimestamp) {
		t.Fatalf("future timestamp: got %v", err)
	}
	if err := Verify(newReq(t, body), secret, body, now); !errors.Is(err, ErrMissingHeaders) {
		t.Fatalf("unsigned: got %v", err)
	}
}

func TestPathIsSigned(t *testing.T) {
	secret, body, now := []byte("k"), []byte("x"), time.Now()
	req := newReq(t, body)
	Sign(req, "h", secret, body, now)
	req.URL.Path = "/api/v1/sbom"
	if err := Verify(req, secret, body, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed path: got %v", err)
	}
}

func TestRandomTokenUnique(t *testing.T) {
	a, _ := RandomToken(32)
	b, _ := RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatalf("weak tokens %q %q", a, b)
	}
	if bytes.Equal(HashToken(a), HashToken(b)) {
		t.Fatal("hash collision")
	}
}
