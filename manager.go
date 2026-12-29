package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// minKeyLen is the minimum signing-key length (256-bit) for HMAC-SHA256.
const minKeyLen = 32

// Manager signs, reads and writes session cookies. The MVP is cookie-only: the
// whole session lives in a signed cookie. It is safe for concurrent use.
type Manager struct {
	keys        [][]byte // first signs, all verify (rotation)
	cookie      cookieConfig
	ttl         time.Duration
	absoluteTTL time.Duration // 0 disables the absolute cap
	now         func() time.Time
}

// New creates a Manager with the given signing secret and options. The Secure
// cookie attribute defaults to true; disable it with WithSecure(false) only for
// local HTTP development. New panics if any signing key is shorter than 32
// bytes: a weak key is a configuration error that must fail at startup.
func New(secret []byte, opts ...Option) *Manager {
	m := &Manager{
		// Copy the key so a later mutation of the caller's slice cannot change
		// signatures, keeping the Manager safe for concurrent use.
		keys: [][]byte{append([]byte(nil), secret...)},
		cookie: cookieConfig{
			name:     defaultName,
			path:     defaultPath,
			secure:   true,
			sameSite: http.SameSiteLaxMode,
		},
		ttl: defaultTTL,
		now: time.Now,
	}
	for _, o := range opts {
		o(m)
	}
	for _, k := range m.keys {
		if len(k) < minKeyLen {
			panic("session: signing key must be at least 32 bytes")
		}
	}
	return m
}

// maxCandidates bounds how many cookies of the session's name one request
// is checked for, so that a request stuffed with them costs a fixed amount.
const maxCandidates = 8

// Load reads and verifies the session cookie from the request.
//
// A request can carry more than one cookie of the session's name: one set
// for another path or domain before the configuration changed, or one planted
// from a sibling subdomain. The first that verifies and has not expired is the
// session, so a stale or foreign cookie ahead of the real one does not end it.
// When none does, the error is ErrExpired if a genuine one has expired and
// ErrInvalid otherwise.
func (m *Manager) Load(r *http.Request) (*Session, error) {
	var firstErr error
	seen := 0
	for _, c := range r.CookiesNamed(m.cookie.name) {
		if c.Value == "" {
			continue
		}
		if seen++; seen > maxCandidates {
			break
		}

		s, err := m.loadValue(c.Value)
		if err == nil {
			return s, nil
		}
		if firstErr == nil || err == ErrExpired {
			firstErr = err
		}
	}
	if firstErr == nil {
		return nil, ErrNoSession
	}
	return nil, firstErr
}

// loadValue verifies one cookie value and decodes the session in it.
func (m *Manager) loadValue(value string) (*Session, error) {
	// Reject an oversized cookie before doing any work on it.
	if len(value)+len(m.cookie.name) > maxCookieSize {
		return nil, ErrInvalid
	}
	payload, err := m.unsign(value)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, ErrInvalid
	}
	now := m.now()
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		// Expiry is exclusive: a cookie is invalid at ExpiresAt and after.
		return nil, ErrExpired
	}
	// Enforce the absolute lifetime cap: a session older than CreatedAt plus
	// the absolute TTL is expired regardless of how recently it was refreshed,
	// so a continually active session cannot live forever.
	if m.absoluteTTL > 0 && !s.CreatedAt.IsZero() &&
		!now.Before(s.CreatedAt.Add(m.absoluteTTL)) {
		return nil, ErrExpired
	}
	return &s, nil
}

// LoadOrNew reads the session cookie, or returns a fresh empty session when
// there is none or it is invalid. It is the discoverable way to start a session
// in a handler that does not use Middleware - for example a login endpoint that
// sets the cookie:
//
//	s := m.LoadOrNew(r)
//	s.Subject = userID
//	m.Save(w, s)
func (m *Manager) LoadOrNew(r *http.Request) *Session {
	if s, err := m.Load(r); err == nil {
		return s
	}
	return &Session{}
}

// Save writes the session as a signed cookie. It assigns an ID and timestamps
// when missing and refreshes the expiry to now+TTL.
func (m *Manager) Save(w http.ResponseWriter, s *Session) error {
	if s == nil {
		return ErrNilSession
	}
	now := m.now()
	if s.ID == "" {
		id, err := newID()
		if err != nil {
			return err
		}
		s.ID = id
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	s.ExpiresAt = now.Add(m.ttl)

	// The cookie does not outlive the session: past the absolute limit it
	// would only be sent back to be refused.
	if m.absoluteTTL > 0 {
		if limit := s.CreatedAt.Add(m.absoluteTTL); limit.Before(s.ExpiresAt) {
			s.ExpiresAt = limit
		}
	}

	payload, err := json.Marshal(s)
	if err != nil {
		return err
	}
	value := m.sign(payload)
	// Count the whole Set-Cookie budget: value, name, the attributes that take
	// space on the wire (Path and Domain) and a fixed allowance for the rest
	// (Expires, Max-Age, Secure, HttpOnly, SameSite and their separators), so a
	// cookie that passes here also fits under the browser limit.
	budget := len(value) + len(m.cookie.name) +
		len(m.cookie.path) + len(m.cookie.domain) + cookieAttrOverhead
	if budget > maxCookieSize {
		return ErrTooLarge
	}

	http.SetCookie(w, &http.Cookie{
		Name:     m.cookie.name,
		Value:    value,
		Path:     m.cookie.path,
		Domain:   m.cookie.domain,
		Expires:  s.ExpiresAt,
		MaxAge:   maxAge(s.ExpiresAt.Sub(now)),
		Secure:   m.cookie.secure,
		HttpOnly: true,
		SameSite: m.cookie.sameSite,
	})
	return nil
}

// maxAge is the Max-Age of a cookie that has d left to live: whole seconds,
// and a cookie with none left is one to delete.
func maxAge(d time.Duration) int {
	if d <= 0 {
		return -1
	}
	if d < time.Second {
		return 1
	}
	return int(d / time.Second)
}

// Destroy clears the session cookie in the response. Because the session is a
// stateless signed cookie, Destroy cannot invalidate a copy the client already
// holds: a captured cookie stays valid until its ExpiresAt. Keep the TTL short,
// and for hard revocation pair this with a server-side denylist of session IDs.
func (m *Manager) Destroy(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookie.name,
		Value:    "",
		Path:     m.cookie.path,
		Domain:   m.cookie.domain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   m.cookie.secure,
		HttpOnly: true,
		SameSite: m.cookie.sameSite,
	})
}

// sessionKey is the private context key for the loaded session.
type sessionKey struct{}

// Middleware loads the session into the request context, creating a fresh empty
// session when there is none or it is invalid. Handlers read it with From and
// persist changes with Save.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := m.Load(r)
		if err != nil {
			s = &Session{}
		}
		ctx := context.WithValue(r.Context(), sessionKey{}, s)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// From returns the session stored in the context by Middleware.
func From(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(*Session)
	return s, ok
}

// newID returns a random session ID.
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// RegenerateID assigns a fresh session ID. Call it right after a privilege
// change (for example a successful login), then Save, to avoid session
// fixation.
func (s *Session) RegenerateID() error {
	id, err := newID()
	if err != nil {
		return err
	}
	s.ID = id
	return nil
}
