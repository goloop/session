package session

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var edgeKey = []byte("0123456789abcdef0123456789abcdef")

// cookieFor saves s with m and returns the cookie it set.
func cookieFor(t *testing.T, m *Manager, s *Session) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := m.Save(rec, s); err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Save set %d cookies", len(cookies))
	}
	return cookies[0]
}

func requestWith(values ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, v := range values {
		r.AddCookie(&http.Cookie{Name: "session", Value: v})
	}
	return r
}

// A stale or foreign cookie of the same name ahead of the real one does not
// end the session.
func TestLoadSkipsCookiesThatDoNotVerify(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	m := New(edgeKey, WithClock(func() time.Time { return now }))
	good := cookieFor(t, m, &Session{Subject: "u1"}).Value

	other := New([]byte("another key, another key, another key"), WithClock(func() time.Time { return now }))
	foreign := cookieFor(t, other, &Session{Subject: "intruder"}).Value

	old := New(edgeKey, WithClock(func() time.Time { return now.Add(-48 * time.Hour) }))
	expired := cookieFor(t, old, &Session{Subject: "u1"}).Value

	for name, values := range map[string][]string{
		"garbage first":  {"garbage", good},
		"foreign first":  {foreign, good},
		"expired first":  {expired, good},
		"several first":  {"x", foreign, expired, "v1.a.b", good},
		"real one first": {good, foreign},
		"real one only":  {good},
	} {
		s, err := m.Load(requestWith(values...))
		if err != nil || s.Subject != "u1" {
			t.Errorf("%s: %+v, %v", name, s, err)
		}
	}

	// A cookie signed with another key is never the session.
	if s, err := m.Load(requestWith(foreign)); !errors.Is(err, ErrInvalid) || s != nil {
		t.Errorf("foreign only: %+v, %v", s, err)
	}

	// With nothing valid, an expired genuine cookie is what the error tells.
	for name, values := range map[string][]string{
		"expired then garbage": {expired, "garbage"},
		"garbage then expired": {"garbage", expired},
		"expired only":         {expired},
	} {
		if _, err := m.Load(requestWith(values...)); !errors.Is(err, ErrExpired) {
			t.Errorf("%s: %v, want ErrExpired", name, err)
		}
	}
	if _, err := m.Load(requestWith("garbage", foreign)); !errors.Is(err, ErrInvalid) {
		t.Errorf("garbage and foreign: %v, want ErrInvalid", err)
	}
	if _, err := m.Load(requestWith()); !errors.Is(err, ErrNoSession) {
		t.Errorf("no cookie: %v, want ErrNoSession", err)
	}
	if _, err := m.Load(requestWith("")); !errors.Is(err, ErrNoSession) {
		t.Errorf("empty cookie: %v, want ErrNoSession", err)
	}

	// The search is bounded: past the limit a cookie is not looked at.
	many := make([]string, 0, maxCandidates+1)
	for i := 0; i < maxCandidates; i++ {
		many = append(many, "garbage")
	}
	if _, err := m.Load(requestWith(append(many, good)...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("past the limit: %v, want ErrInvalid", err)
	}
	if s, err := m.Load(requestWith(append(many[:maxCandidates-1:maxCandidates-1], good)...)); err != nil || s.Subject != "u1" {
		t.Errorf("at the limit: %+v, %v", s, err)
	}
}

// The cookie does not outlive the absolute limit of the session.
func TestCookieStopsAtTheAbsoluteLimit(t *testing.T) {
	created := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	now := created
	m := New(edgeKey, WithTTL(time.Hour), WithAbsoluteTTL(90*time.Minute), WithClock(func() time.Time { return now }))

	s := &Session{Subject: "u1"}
	c := cookieFor(t, m, s)
	if !s.ExpiresAt.Equal(created.Add(time.Hour)) || c.MaxAge != 3600 {
		t.Fatalf("fresh session: expires %v, Max-Age %d", s.ExpiresAt, c.MaxAge)
	}

	// An hour in, a refresh would run past the limit: it stops there.
	now = created.Add(time.Hour)
	c = cookieFor(t, m, s)
	limit := created.Add(90 * time.Minute)
	if !s.ExpiresAt.Equal(limit) || c.MaxAge != 1800 || !c.Expires.Equal(limit) {
		t.Fatalf("refresh near the limit: expires %v, cookie %v, Max-Age %d", s.ExpiresAt, c.Expires, c.MaxAge)
	}
	if got, err := m.Load(requestWith(c.Value)); err != nil || got.Subject != "u1" {
		t.Fatalf("before the limit: %+v, %v", got, err)
	}

	now = limit
	if _, err := m.Load(requestWith(c.Value)); !errors.Is(err, ErrExpired) {
		t.Fatalf("at the limit: %v", err)
	}

	// Saved past the limit, the cookie is one the browser drops.
	now = limit.Add(time.Minute)
	rec := httptest.NewRecorder()
	if err := m.Save(rec, s); err != nil {
		t.Fatal(err)
	}
	if h := rec.Header().Get("Set-Cookie"); !strings.Contains(h, "Max-Age=0") {
		t.Errorf("past the limit: %s", h)
	}

	// Without an absolute limit nothing changes.
	plain := New(edgeKey, WithTTL(time.Hour), WithClock(func() time.Time { return now }))
	p := &Session{CreatedAt: created.Add(-1000 * time.Hour)}
	if c := cookieFor(t, plain, p); c.MaxAge != 3600 || !p.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("no absolute limit: expires %v, Max-Age %d", p.ExpiresAt, c.MaxAge)
	}

	// A lifetime under a second is still a cookie, not a deletion.
	short := New(edgeKey, WithTTL(300*time.Millisecond), WithClock(func() time.Time { return now }))
	if c := cookieFor(t, short, &Session{}); c.MaxAge != 1 {
		t.Errorf("sub-second lifetime: Max-Age %d", c.MaxAge)
	}
}
