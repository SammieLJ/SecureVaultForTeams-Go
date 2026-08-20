package main

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	encKey = make([]byte, 32)
	GlobalSessionStore = NewSessionStore()

	templates = template.Must(template.New("").Funcs(template.FuncMap{
		"plus":          func(a, b int) int { return a + b },
		"minus":         func(a, b int) int { return a - b },
		"daysUntil":     daysUntil,
		"teamBadgeClass": func(name string) string { return "badge-primary" },
	}).ParseGlob("templates/*.html"))

	os.Exit(m.Run())
}

func TestHandleLoginPage(t *testing.T) {
	GlobalSessionStore = NewSessionStore()
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()

	handleLoginPage(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	body := w.Body.String()
	if !strings.Contains(body, "<form") {
		t.Error("login page should contain a form")
	}
}

func TestHandleLoginPageAlreadyLoggedIn(t *testing.T) {
	GlobalSessionStore = NewSessionStore()
	token := GlobalSessionStore.Create("user-1", "alice", "USER", nil)

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	w := httptest.NewRecorder()

	handleLoginPage(w, req)

	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want %d (redirect)", w.Code, http.StatusSeeOther)
	}
	loc := w.Header().Get("Location")
	if loc != "/" {
		t.Errorf("Location = %q, want %q", loc, "/")
	}
}

func TestHandleLoginRedirect(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()

	sess := mustLogin(w, req)
	if sess != nil {
		t.Error("mustLogin should return nil when no session")
	}

	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want %d", w.Code, http.StatusSeeOther)
	}
	loc := w.Header().Get("Location")
	if loc != "/login" {
		t.Errorf("Location = %q, want %q", loc, "/login")
	}
}

func TestHandleLoginRedirectWithSession(t *testing.T) {
	GlobalSessionStore = NewSessionStore()
	token := GlobalSessionStore.Create("user-1", "alice", "USER", nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	w := httptest.NewRecorder()

	sess := mustLogin(w, req)
	if sess == nil {
		t.Fatal("mustLogin should return session when cookie is valid")
	}
	if sess.Username != "alice" {
		t.Errorf("Username = %q, want %q", sess.Username, "alice")
	}
	if w.Code == http.StatusSeeOther {
		t.Error("should not redirect when session exists")
	}
}

func TestHandleLogout(t *testing.T) {
	GlobalSessionStore = NewSessionStore()
	token := GlobalSessionStore.Create("user-1", "alice", "USER", nil)

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	w := httptest.NewRecorder()

	handleLogout(w, req)

	if GlobalSessionStore.Get(token) != nil {
		t.Error("session should be deleted after logout")
	}
	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want %d", w.Code, http.StatusSeeOther)
	}
	loc := w.Header().Get("Location")
	if loc != "/login" {
		t.Errorf("Location = %q, want %q", loc, "/login")
	}

	var clearedCookie bool
	for _, c := range w.Result().Cookies() {
		if c.Name == "session" && (c.Value == "" || c.MaxAge < 0) {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Error("session cookie should be cleared on logout")
	}
}

func TestHandleLogoutNoSession(t *testing.T) {
	GlobalSessionStore = NewSessionStore()

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	w := httptest.NewRecorder()

	handleLogout(w, req)

	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want %d", w.Code, http.StatusSeeOther)
	}
}

func TestHandlePrivacyPage(t *testing.T) {
	GlobalSessionStore = NewSessionStore()

	req := httptest.NewRequest(http.MethodGet, "/privacy", nil)
	w := httptest.NewRecorder()

	handlePrivacy(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Privacy") {
		t.Error("privacy page should contain 'Privacy'")
	}
}
