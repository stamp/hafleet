// Package auth signs and verifies agent requests with HMAC-SHA256.
//
// Each request carries three headers:
//
//	X-Hafleet-Host:      host id issued at enrollment
//	X-Hafleet-Timestamp: unix seconds
//	X-Hafleet-Signature: hex(HMAC-SHA256(secret, canonical))
//
// where canonical = METHOD "\n" PATH "\n" TIMESTAMP "\n" hex(SHA256(body)).
// The timestamp is checked against a maximum clock skew to limit replay.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	HeaderHost      = "X-Hafleet-Host"
	HeaderTimestamp = "X-Hafleet-Timestamp"
	HeaderSignature = "X-Hafleet-Signature"

	// MaxSkew is how far the agent clock may differ from the server clock.
	MaxSkew = 5 * time.Minute
)

var (
	ErrMissingHeaders = errors.New("missing signature headers")
	ErrBadTimestamp   = errors.New("timestamp outside allowed skew")
	ErrBadSignature   = errors.New("invalid signature")
)

func canonical(method, path string, ts int64, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(method + "\n" + path + "\n" + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:]))
}

func mac(secret, msg []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(msg)
	return m.Sum(nil)
}

// Sign adds signature headers to req. body must be the exact bytes sent.
func Sign(req *http.Request, hostID string, secret, body []byte, now time.Time) {
	ts := now.Unix()
	sig := mac(secret, canonical(req.Method, req.URL.Path, ts, body))
	req.Header.Set(HeaderHost, hostID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, hex.EncodeToString(sig))
}

// HostID returns the host id claimed by the request, before verification.
func HostID(r *http.Request) string { return r.Header.Get(HeaderHost) }

// CheckHeaders checks that the signature headers are present and the
// timestamp is within MaxSkew. It needs no secret or body, so the server can
// run it before reading a large request body.
func CheckHeaders(r *http.Request, now time.Time) (int64, error) {
	tsRaw, sigRaw := r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderSignature)
	if r.Header.Get(HeaderHost) == "" || tsRaw == "" || sigRaw == "" {
		return 0, ErrMissingHeaders
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return 0, ErrBadTimestamp
	}
	if d := now.Sub(time.Unix(ts, 0)); d > MaxSkew || d < -MaxSkew {
		return 0, ErrBadTimestamp
	}
	if len(sigRaw) != 2*sha256.Size {
		return 0, ErrBadSignature
	}
	return ts, nil
}

// Verify checks the signature on r against secret.
func Verify(r *http.Request, secret, body []byte, now time.Time) error {
	ts, err := CheckHeaders(r, now)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(r.Header.Get(HeaderSignature))
	if err != nil {
		return ErrBadSignature
	}
	if !hmac.Equal(sig, mac(secret, canonical(r.Method, r.URL.Path, ts, body))) {
		return ErrBadSignature
	}
	return nil
}

// RandomToken returns n random bytes, base64url encoded without padding.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken returns the SHA-256 of a token, used to store enrollment
// tokens without keeping them in plain text.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
