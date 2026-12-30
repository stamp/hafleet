package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/stamp/hafleet/internal/server/store/memstore"
)

const testOrigin = "https://hafleet.example"

// sameSite sends every request as if the browser were on testOrigin: Host
// and Origin match HAFLEET_PUBLIC_URL, as they do behind a proxy.
type sameSite struct{ next http.RoundTripper }

func (s sameSite) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "hafleet.example"
	if r.Header.Get("Origin") == "" {
		r.Header.Set("Origin", testOrigin)
	}
	return s.next.RoundTrip(r)
}

type authEnv struct {
	t   *testing.T
	srv *httptest.Server
	st  *memstore.Store
	s   *Server
}

func newAuthEnv(t *testing.T, cfg Config) *authEnv {
	cfg.AdminToken, cfg.InsecureCookies = adminToken, true
	cfg.Alerts.PublicURL = testOrigin
	e := &authEnv{t: t, st: memstore.New()}
	e.s = New(e.st, cfg, nil, nil)
	e.srv = httptest.NewServer(e.s.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// browser is a client with its own cookies, and no redirects followed.
func (e *authEnv) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: sameSite{http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (e *authEnv) do(c *http.Client, method, path, ctype string, body io.Reader) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, body)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *authEnv) form(c *http.Client, path string, v url.Values) (*http.Response, string) {
	return e.do(c, "POST", path, "application/x-www-form-urlencoded", strings.NewReader(v.Encode()))
}

func (e *authEnv) json(c *http.Client, path string, v any) (*http.Response, string) {
	b, _ := json.Marshal(v)
	return e.do(c, "POST", path, "application/json", bytes.NewReader(b))
}

func (e *authEnv) loggedIn(c *http.Client) bool {
	resp, _ := e.do(c, "GET", "/", "", nil)
	return resp.StatusCode == http.StatusOK
}

// authenticator is a software passkey: one P-256 key, like a phone's.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte // user handle, set at registration
	count  uint32
}

func newAuthenticator() *authenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{key: k, id: id}
}

var b64 = base64.RawURLEncoding

func clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": testOrigin})
	return b
}

func (a *authenticator) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte("hafleet.example"))
	a.count++
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	return append(out, attested...)
}

// create answers navigator.credentials.create with "none" attestation.
func (a *authenticator) create(t *testing.T, options string) map[string]any {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(options), &o); err != nil {
		t.Fatalf("registration options: %v\n%s", err, options)
	}
	a.handle, _ = b64.DecodeString(o.PublicKey.User.ID)
	x, y := make([]byte, 32), make([]byte, 32)
	a.key.X.FillBytes(x)
	a.key.Y.FillBytes(y)
	cose, _ := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	attested := make([]byte, 16) // AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.id)))
	attested = append(attested, a.id...)
	attested = append(attested, cose...)
	att, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(0x45, attested)})
	return map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(clientData("webauthn.create", o.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att), "transports": []string{"internal"}}}
}

// get answers navigator.credentials.get.
func (a *authenticator) get(t *testing.T, options string) map[string]any {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(options), &o); err != nil {
		t.Fatalf("login options: %v\n%s", err, options)
	}
	cd := clientData("webauthn.get", o.PublicKey.Challenge)
	ad := a.authData(0x05, nil)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.handle)}}
}

var linkRe = regexp.MustCompile(`https://hafleet\.example/in/([A-Za-z0-9_-]+)`)

func TestPasskeysAndLoginLinks(t *testing.T) {
	e := newAuthEnv(t, Config{})

	// The admin adds a user and gets a login link.
	admin := e.browser()
	if resp, _ := e.form(admin, "/login", url.Values{"token": {adminToken}}); resp.StatusCode != http.StatusSeeOther || !e.loggedIn(admin) {
		t.Fatal("admin token login failed")
	}
	_, body := e.form(admin, "/settings/users", url.Values{"name": {"Stamp"}})
	m := linkRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no login link on the page:\n%s", body)
	}
	token := m[1]

	// Opening the link does not use it (chat apps preview links).
	phone := e.browser()
	for range 2 {
		if resp, body := e.do(phone, "GET", "/in/"+token, "", nil); resp.StatusCode != 200 || !strings.Contains(body, "Log in as Stamp") {
			t.Fatalf("link page: %d\n%s", resp.StatusCode, body)
		}
	}
	// A post from another site cannot use it.
	evil := e.browser()
	req, _ := http.NewRequest("POST", e.srv.URL+"/in/"+token, nil)
	req.Header.Set("Origin", "https://evil.example")
	if resp, err := evil.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site use: %v %v", resp, err)
	}
	resp, _ := e.form(phone, "/in/"+token, nil)
	if loc := resp.Header.Get("Location"); loc != "/account?welcome=1" || !e.loggedIn(phone) {
		t.Fatalf("link login: %d %q", resp.StatusCode, loc)
	}
	// It works once.
	if _, body := e.form(e.browser(), "/in/"+token, nil); strings.Contains(body, "Log in as") {
		t.Fatal("link worked twice")
	}
	if _, body := e.do(e.browser(), "GET", "/in/"+token, "", nil); !strings.Contains(body, "no longer works") {
		t.Fatalf("used link page:\n%s", body)
	}

	// The new user adds a passkey.
	key := newAuthenticator()
	resp, opts := e.json(phone, "/account/passkeys/begin", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("register begin: %d %s", resp.StatusCode, opts)
	}
	if resp, body := e.json(phone, "/account/passkeys/finish", key.create(t, opts)); resp.StatusCode != 200 {
		t.Fatalf("register finish: %d %s", resp.StatusCode, body)
	}
	if _, body := e.do(phone, "GET", "/account", "", nil); !strings.Contains(body, "Last used") && !strings.Contains(body, "Not used yet") {
		t.Fatalf("account page has no passkey:\n%s", body)
	}

	// Log in with it on a fresh browser.
	laptop := e.browser()
	_, opts = e.json(laptop, "/login/passkey/begin", nil)
	if resp, body := e.json(laptop, "/login/passkey/finish", key.get(t, opts)); resp.StatusCode != 200 || !e.loggedIn(laptop) {
		t.Fatalf("passkey login: %d %s", resp.StatusCode, body)
	}
	if _, body := e.do(laptop, "GET", "/", "", nil); !strings.Contains(body, `href="/account">Stamp</a>`) {
		t.Fatal("the menu does not show who is logged in")
	}

	// A replayed login (same challenge, old answer) fails.
	_, opts = e.json(laptop, "/login/passkey/begin", nil)
	answer := key.get(t, opts)
	e.json(laptop, "/login/passkey/finish", answer)
	if resp, _ := e.json(laptop, "/login/passkey/finish", answer); resp.StatusCode == 200 {
		t.Fatal("replayed login accepted")
	}

	// An unknown passkey is refused.
	stranger := e.browser()
	other := newAuthenticator()
	other.handle = []byte("nobody")
	_, opts = e.json(stranger, "/login/passkey/begin", nil)
	if resp, _ := e.json(stranger, "/login/passkey/finish", other.get(t, opts)); resp.StatusCode != http.StatusUnauthorized || e.loggedIn(stranger) {
		t.Fatalf("unknown passkey: %d", resp.StatusCode)
	}

	// The admin token has no passkeys of its own.
	if resp, _ := e.json(admin, "/account/passkeys/begin", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("admin register: %d", resp.StatusCode)
	}

	// Deleting the user ends their sessions at once.
	users, _ := e.st.ListUsers(t.Context())
	if len(users) != 1 || users[0].Passkeys != 1 {
		t.Fatalf("users = %+v", users)
	}
	e.form(admin, "/settings/users/"+strconv.FormatInt(users[0].ID, 10)+"/delete", nil)
	if e.loggedIn(phone) || e.loggedIn(laptop) {
		t.Fatal("deleted user still logged in")
	}
	_, opts = e.json(laptop, "/login/passkey/begin", nil)
	if resp, _ := e.json(laptop, "/login/passkey/finish", key.get(t, opts)); resp.StatusCode == 200 {
		t.Fatal("deleted user's passkey still works")
	}
}

func TestTokenLoginOff(t *testing.T) {
	e := newAuthEnv(t, Config{DisableTokenLogin: true})
	b := e.browser()
	if resp, _ := e.form(b, "/login", url.Values{"token": {adminToken}}); resp.StatusCode != http.StatusForbidden || e.loggedIn(b) {
		t.Fatalf("token login allowed: %d", resp.StatusCode)
	}
	if _, body := e.do(b, "GET", "/login", "", nil); strings.Contains(body, `name="token"`) || !strings.Contains(body, "data-passkey-login") {
		t.Fatalf("login page:\n%s", body)
	}
	// A cookie from when it was allowed stops working.
	b.Jar.SetCookies(mustURL(e.srv.URL), []*http.Cookie{{Name: sessionCookie, Value: e.s.signSession(0, time.Now().Add(time.Hour), "0")}})
	if e.loggedIn(b) {
		t.Fatal("admin token session still valid")
	}
	// The API still takes the token.
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("API with token: %v %v", resp, err)
	}
	// The command line's link gets the first user in.
	u, err := CreateUser(t.Context(), e.st, "Stamp", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	token, _ := IssueLoginLink(t.Context(), e.st, u.ID, 0, LoginLinkTTL, time.Now())
	if resp, _ := e.form(b, "/in/"+token, nil); resp.StatusCode != http.StatusSeeOther || !e.loggedIn(b) {
		t.Fatal("login link did not work with token login off")
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }
