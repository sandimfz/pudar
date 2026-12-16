// Package auth provides the single-owner password login and sessions,
// mirroring the Kas Transparan pattern. Passkey support can be added
// here later without touching the web layer's session handling.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// Authenticator holds the owner password and login sessions.
type Authenticator struct {
	password string

	sessionsMu sync.Mutex
	sessions   map[string]time.Time // token -> expiry

	loginMu sync.Mutex
}

func New(password string) *Authenticator {
	return &Authenticator{
		password: password,
		sessions: map[string]time.Time{},
	}
}

func (a *Authenticator) LoggedIn(r *http.Request) bool {
	c, err := r.Cookie("session")
	if err != nil {
		return false
	}
	a.sessionsMu.Lock()
	defer a.sessionsMu.Unlock()
	return time.Now().Before(a.sessions[c.Value])
}

func (a *Authenticator) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request) {
	a.loginMu.Lock() // one attempt at a time
	defer a.loginMu.Unlock()

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	x := sha256.Sum256([]byte(r.FormValue("password")))
	y := sha256.Sum256([]byte(a.password))
	if subtle.ConstantTimeCompare(x[:], y[:]) != 1 {
		time.Sleep(time.Second) // slow down guessing
		http.Error(w, "wrong password", http.StatusUnauthorized)
		return
	}
	if err := a.startSession(w); err != nil {
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// startSession creates a login session and sets its cookie.
func (a *Authenticator) startSession(w http.ResponseWriter) error {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	token := hex.EncodeToString(buf)
	a.sessionsMu.Lock()
	a.sessions[token] = time.Now().Add(30 * 24 * time.Hour)
	a.sessionsMu.Unlock()
	a.setCookie(w, token, 30*24*3600)
	return nil
}

func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		a.sessionsMu.Lock()
		delete(a.sessions, c.Value)
		a.sessionsMu.Unlock()
	}
	a.setCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
