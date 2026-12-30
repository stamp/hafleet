package server

// Portal users log in with a passkey, or with a single-use login link that
// a logged-in user creates for them (a new user, or one on a new device).
// After a link the portal offers to add a passkey. The admin token still
// works for the API and, unless turned off, as a login on the login page.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/stamp/hafleet/internal/server/store"
)

const (
	ceremonyCookie = "hafleet_ceremony"
	ceremonyTTL    = 5 * time.Minute
	maxCeremonies  = 1000
	// LoginLinkTTL is how long a login link works.
	LoginLinkTTL = 24 * time.Hour
	// PathLoginLink is where login links point: /in/<token>.
	PathLoginLink = "/in/"
)

// authState holds the WebAuthn setup and ceremonies in progress.
type authState struct {
	once  sync.Once
	wa    *webauthn.WebAuthn
	waErr error

	mu         sync.Mutex
	ceremonies map[string]ceremony
}

// ceremony is a passkey login (user 0) or registration in progress.
type ceremony struct {
	data    webauthn.SessionData
	user    int64
	expires time.Time
}

// sessionUser is who a portal session belongs to. ID 0 is the admin token.
type sessionUser struct {
	ID   int64
	Name string
}

func (u sessionUser) Admin() bool { return u.ID == 0 }

type ctxKey struct{}

func userFrom(ctx context.Context) (sessionUser, bool) {
	u, ok := ctx.Value(ctxKey{}).(sessionUser)
	return u, ok
}

// portalURL is the portal's address: HAFLEET_PUBLIC_URL, else the request's.
func (s *Server) portalURL(r *http.Request) string {
	if s.cfg.Alerts.PublicURL != "" {
		return strings.TrimRight(s.cfg.Alerts.PublicURL, "/")
	}
	scheme := "https"
	if r.TLS == nil && s.cfg.InsecureCookies {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

// webAuthn is set up from HAFLEET_PUBLIC_URL: a passkey belongs to one
// domain, so it needs a fixed address.
func (s *Server) webAuthn() (*webauthn.WebAuthn, error) {
	s.auth.once.Do(func() {
		base := strings.TrimRight(s.cfg.Alerts.PublicURL, "/")
		u, err := url.Parse(base)
		if base == "" || err != nil || u.Host == "" {
			s.auth.waErr = errors.New("passkeys need HAFLEET_PUBLIC_URL, the address the portal is opened on")
			return
		}
		s.auth.wa, s.auth.waErr = webauthn.New(&webauthn.Config{
			RPID:          u.Hostname(),
			RPDisplayName: "hafleet",
			RPOrigins:     []string{u.Scheme + "://" + u.Host},
		})
	})
	return s.auth.wa, s.auth.waErr
}

// PasskeysEnabled reports whether passkeys can be used with this config.
func (s *Server) PasskeysEnabled() bool {
	_, err := s.webAuthn()
	return err == nil
}

// --- sessions --------------------------------------------------------------

func (s *Server) sessionGen(ctx context.Context) string {
	b, err := s.store.GetKV(ctx, kvSessionGen)
	if err != nil {
		return "0"
	}
	return string(b)
}

// signSession signs "<user>.<expiry>". The key includes the admin token
// and the "log out everywhere" generation, so changing either ends every
// session.
func (s *Server) signSession(uid int64, exp time.Time, gen string) string {
	key := sha256.Sum256([]byte("hafleet-session:" + gen + ":" + s.cfg.AdminToken))
	v := strconv.FormatInt(uid, 10) + "." + strconv.FormatInt(exp.Unix(), 10)
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("session:" + v))
	return v + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// sessionFrom returns the user of a valid session cookie. A deleted user's
// sessions stop working at once.
func (s *Server) sessionFrom(r *http.Request) (sessionUser, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.cfg.AdminToken == "" {
		return sessionUser{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return sessionUser{}, false
	}
	uid, err1 := strconv.ParseInt(parts[0], 10, 64)
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || uid < 0 || s.now().Unix() > exp {
		return sessionUser{}, false
	}
	if !hmac.Equal([]byte(c.Value), []byte(s.signSession(uid, time.Unix(exp, 0), s.sessionGen(r.Context())))) {
		return sessionUser{}, false
	}
	if uid == 0 {
		if s.cfg.DisableTokenLogin {
			return sessionUser{}, false
		}
		return sessionUser{Name: "admin token"}, true
	}
	u, err := s.store.GetUser(r.Context(), uid)
	if err != nil {
		return sessionUser{}, false
	}
	return sessionUser{ID: u.ID, Name: u.Name}, true
}

func (s *Server) validSession(r *http.Request) bool {
	_, ok := s.sessionFrom(r)
	return ok
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, uid int64) {
	exp := s.now().Add(sessionTTL)
	// MaxAge counts from when the browser receives the cookie, so a
	// browser whose clock differs from the server's keeps it for the
	// session's lifetime; the signed value still expires at exp.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is on unless explicitly disabled for plain-HTTP testing
		Name: sessionCookie, Value: s.signSession(uid, exp, s.sessionGen(r.Context())), Path: "/", Expires: exp,
		MaxAge: int(sessionTTL / time.Second), HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) setCeremonyCookie(w http.ResponseWriter, value string) {
	c := &http.Cookie{ //nolint:gosec // G124: see startSession
		Name: ceremonyCookie, Value: value, Path: "/", HttpOnly: true, Secure: !s.cfg.InsecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ceremonyTTL / time.Second),
	}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// --- ceremonies ------------------------------------------------------------

func (s *Server) putCeremony(w http.ResponseWriter, data *webauthn.SessionData, user int64) error {
	key, now := randomToken(), s.now()
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if s.auth.ceremonies == nil {
		s.auth.ceremonies = map[string]ceremony{}
	}
	for k, c := range s.auth.ceremonies {
		if now.After(c.expires) {
			delete(s.auth.ceremonies, k)
		}
	}
	if len(s.auth.ceremonies) >= maxCeremonies {
		return errors.New("too many passkey attempts in progress, try again in a few minutes")
	}
	s.auth.ceremonies[key] = ceremony{data: *data, user: user, expires: now.Add(ceremonyTTL)}
	s.setCeremonyCookie(w, key)
	return nil
}

func (s *Server) takeCeremony(w http.ResponseWriter, r *http.Request, user int64) (webauthn.SessionData, bool) {
	c, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return webauthn.SessionData{}, false
	}
	s.setCeremonyCookie(w, "")
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	cer, ok := s.auth.ceremonies[c.Value]
	delete(s.auth.ceremonies, c.Value)
	if !ok || cer.user != user || s.now().After(cer.expires) {
		return webauthn.SessionData{}, false
	}
	return cer.data, true
}

// waUser adapts a user and their passkeys to webauthn.User.
type waUser struct {
	u     store.User
	creds []webauthn.Credential
}

func (w waUser) WebAuthnID() []byte                         { return w.u.Handle }
func (w waUser) WebAuthnName() string                       { return w.u.Name }
func (w waUser) WebAuthnDisplayName() string                { return w.u.Name }
func (w waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (s *Server) loadWAUser(ctx context.Context, u store.User) (waUser, error) {
	keys, err := s.store.ListPasskeys(ctx, u.ID)
	if err != nil {
		return waUser{}, err
	}
	wu := waUser{u: u}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Data, &c); err != nil {
			return waUser{}, fmt.Errorf("passkey %s: %w", k.ID, err)
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, nil
}

func credentialID(c *webauthn.Credential) string { return base64.RawURLEncoding.EncodeToString(c.ID) }

// --- passkey login -----------------------------------------------------------

func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !strictSameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if s.logins.Blocked(s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in 15 minutes.")
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	opts, data, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		s.log.Error("passkey login begin", "err", err)
		writeError(w, http.StatusInternalServerError, "could not start the passkey login")
		return
	}
	if err := s.putCeremony(w, data, 0); err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !strictSameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	data, ok := s.takeCeremony(w, r, 0)
	if !ok {
		writeError(w, http.StatusBadRequest, "That took too long. Try again.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	var found store.User
	cred, err := wa.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		u, err := s.store.GetUserByHandle(r.Context(), handle)
		if err != nil {
			return nil, err
		}
		found = u
		return s.loadWAUser(r.Context(), u)
	}, data, r)
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("authenticator sign count went backwards (cloned key?)")
	}
	if err != nil {
		s.logins.Fail(ip)
		s.log.Warn("passkey login failed", "remote", ip, "err", err)
		writeError(w, http.StatusUnauthorized, "This passkey is not known here. Ask someone who can log in for a login link.")
		return
	}
	b, _ := json.Marshal(cred)
	if err := s.store.UpdatePasskey(r.Context(), credentialID(cred), b, s.now()); err != nil {
		s.log.Error("update passkey", "err", err)
	}
	s.logins.Reset(ip)
	s.startSession(w, r, found.ID)
	s.log.Info("portal login", "user", found.Name, "method", "passkey", "remote", ip)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// --- passkeys of the logged-in user -----------------------------------------

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r.Context())
	if !strictSameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if me.Admin() {
		writeError(w, http.StatusBadRequest, "You are logged in with the admin token. Add yourself as a user under Settings and open your login link to add a passkey.")
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	u, err := s.store.GetUser(r.Context(), me.ID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "log in again")
		return
	}
	wu, err := s.loadWAUser(r.Context(), u)
	if err != nil {
		s.log.Error("load passkeys", "err", err)
		writeError(w, http.StatusInternalServerError, "could not load your passkeys")
		return
	}
	opts, data, err := wa.BeginRegistration(wu,
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		}))
	if err != nil {
		s.log.Error("passkey registration begin", "err", err)
		writeError(w, http.StatusInternalServerError, "could not start adding a passkey")
		return
	}
	if err := s.putCeremony(w, data, me.ID); err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r.Context())
	if !strictSameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	wa, err := s.webAuthn()
	if err != nil || me.Admin() {
		writeError(w, http.StatusBadRequest, "passkeys are not available")
		return
	}
	data, ok := s.takeCeremony(w, r, me.ID)
	if !ok {
		writeError(w, http.StatusBadRequest, "That took too long. Try again.")
		return
	}
	u, err := s.store.GetUser(r.Context(), me.ID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "log in again")
		return
	}
	wu, err := s.loadWAUser(r.Context(), u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load your passkeys")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	cred, err := wa.FinishRegistration(wu, data, r)
	if err != nil {
		s.log.Warn("passkey registration failed", "user", u.Name, "err", err)
		writeError(w, http.StatusBadRequest, "The passkey could not be saved. Try again.")
		return
	}
	b, _ := json.Marshal(cred)
	err = s.store.AddPasskey(r.Context(), store.Passkey{ID: credentialID(cred), UserID: u.ID, Data: b, CreatedAt: s.now()})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "This device already has a passkey for you.")
		return
	}
	if err != nil {
		s.log.Error("save passkey", "err", err)
		writeError(w, http.StatusInternalServerError, "could not save the passkey")
		return
	}
	s.log.Info("passkey added", "user", u.Name)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/account?added=1"})
}

// --- login links --------------------------------------------------------------

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func linkHash(token string) []byte {
	h := sha256.Sum256([]byte("hafleet-login-link:" + token))
	return h[:]
}

// IssueLoginLink creates a single-use login link for a user and returns
// its token. createdBy is the user who asked for it, 0 for the admin
// token or the command line.
func IssueLoginLink(ctx context.Context, st store.Store, userID, createdBy int64, ttl time.Duration, now time.Time) (string, error) {
	token := randomToken()
	if err := st.CreateLoginLink(ctx, linkHash(token), userID, createdBy, now.Add(ttl), now); err != nil {
		return "", err
	}
	return token, nil
}

// CreateUser adds a portal user with a random WebAuthn handle.
func CreateUser(ctx context.Context, st store.Store, name string, now time.Time) (store.User, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 60 {
		return store.User{}, errors.New("a name of 1–60 characters is needed")
	}
	h := make([]byte, 32)
	_, _ = rand.Read(h)
	return st.CreateUser(ctx, name, h, now)
}

// loginLinkPage shows who a link logs in. Opening it does not use it, so
// link previews in chat apps do not spend it; the button does.
func (s *Server) loginLinkPage(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.PeekLoginLink(r.Context(), linkHash(r.PathValue("token")), s.now())
	data := map[string]any{"Title": "Log in", "Valid": err == nil, "Name": u.Name, "Passkeys": s.PasskeysEnabled()}
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, "loginlink.html", data)
}

func (s *Server) loginLinkUse(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if s.logins.Blocked(ip) {
		http.Redirect(w, r, "/login?e=limit", http.StatusSeeOther)
		return
	}
	u, err := s.store.UseLoginLink(r.Context(), linkHash(r.PathValue("token")), s.now())
	if err != nil {
		s.logins.Fail(ip)
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.renderStatus(w, http.StatusGone, "loginlink.html", map[string]any{"Valid": false})
		return
	}
	s.logins.Reset(ip)
	s.startSession(w, r, u.ID)
	s.log.Info("portal login", "user", u.Name, "method", "link", "remote", ip)
	if u.Passkeys == 0 && s.PasskeysEnabled() {
		http.Redirect(w, r, "/account?welcome=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?login", http.StatusSeeOther)
}

// --- account page -----------------------------------------------------------

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r.Context())
	data := map[string]any{"Me": me, "Passkeys": s.PasskeysEnabled(),
		"Welcome": r.URL.Query().Has("welcome"), "Added": r.URL.Query().Has("added"), "Narrow": true}
	if _, err := s.webAuthn(); err != nil {
		data["PasskeyError"] = err.Error()
	}
	if !me.Admin() {
		keys, err := s.store.ListPasskeys(r.Context(), me.ID)
		if err != nil {
			http.Error(w, "could not load passkeys", http.StatusInternalServerError)
			return
		}
		data["Keys"] = keys
	}
	s.page(w, r, "account.html", "Account", "account", data)
}

func (s *Server) passkeyDeleteForm(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r.Context())
	if err := s.store.DeletePasskey(r.Context(), me.ID, r.PathValue("id")); err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "could not delete the passkey", http.StatusInternalServerError)
		return
	}
	s.log.Info("passkey removed", "user", me.Name)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// --- users (settings) -------------------------------------------------------

// userLinkPage shows a new login link once.
func (s *Server) userLinkPage(w http.ResponseWriter, r *http.Request, u store.User, isNew bool) {
	me, _ := userFrom(r.Context())
	token, err := IssueLoginLink(r.Context(), s.store, u.ID, me.ID, LoginLinkTTL, s.now())
	if err != nil {
		http.Error(w, "could not create a login link", http.StatusInternalServerError)
		return
	}
	s.log.Info("login link created", "user", u.Name, "by", me.Name)
	s.page(w, r, "userlink.html", "Login link", "settings", map[string]any{
		"User": u, "New": isNew, "Link": s.portalURL(r) + PathLoginLink + token,
		"Expires": s.now().Add(LoginLinkTTL), "Narrow": true, "Self": u.ID == me.ID,
	})
}

func (s *Server) userCreateForm(w http.ResponseWriter, r *http.Request) {
	u, err := CreateUser(r.Context(), s.store, r.FormValue("name"), s.now())
	switch {
	case errors.Is(err, store.ErrConflict):
		http.Redirect(w, r, "/settings?e="+url.QueryEscape("There is already a user with that name.")+"#users", http.StatusSeeOther)
		return
	case err != nil:
		http.Redirect(w, r, "/settings?e="+url.QueryEscape("A user needs a name of 1–60 characters.")+"#users", http.StatusSeeOther)
		return
	}
	s.userLinkPage(w, r, u, true)
}

func (s *Server) userForm(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch r.PathValue("action") {
	case "link":
		s.userLinkPage(w, r, u, false)
	case "delete":
		if u.ID == me.ID {
			http.Redirect(w, r, "/settings?e="+url.QueryEscape("You cannot delete yourself. Ask another user to do it.")+"#users", http.StatusSeeOther)
			return
		}
		if err := s.store.DeleteUser(r.Context(), u.ID); err != nil {
			http.Error(w, "could not delete the user", http.StatusInternalServerError)
			return
		}
		s.log.Info("user deleted", "user", u.Name, "by", me.Name)
		http.Redirect(w, r, "/settings#users", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}
