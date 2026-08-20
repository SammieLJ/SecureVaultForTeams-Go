package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGenerateCSRFToken(t *testing.T) {
	token1 := generateCSRFToken()
	if token1 == "" {
		t.Fatal("generateCSRFToken returned empty string")
	}

	token2 := generateCSRFToken()
	if token1 == token2 {
		t.Error("two consecutive tokens should differ")
	}
}

func TestValidateCSRF(t *testing.T) {
	GlobalSessionStore = NewSessionStore()

	csrfToken := generateCSRFToken()
	sessToken := GlobalSessionStore.Create("user-1", "alice", "USER", nil)
	sess := GlobalSessionStore.Get(sessToken)
	sess.CSRFToken = csrfToken

	t.Run("valid token in form value", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/?csrf_token="+csrfToken, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})

		if !validateCSRF(req) {
			t.Error("validateCSRF should return true for valid token")
		}
	})

	t.Run("valid token in header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})
		req.Header.Set("X-CSRF-Token", csrfToken)

		if !validateCSRF(req) {
			t.Error("validateCSRF should return true for valid X-CSRF-Token header")
		}
	})

	t.Run("wrong token fails", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/?csrf_token=wrong-token", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})

		if validateCSRF(req) {
			t.Error("validateCSRF should return false for wrong token")
		}
	})

	t.Run("empty session fails", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/?csrf_token="+csrfToken, nil)

		if validateCSRF(req) {
			t.Error("validateCSRF should return false with no session cookie")
		}
	})

	t.Run("no token in request fails", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})

		if validateCSRF(req) {
			t.Error("validateCSRF should return false when no token provided")
		}
	})
}

func TestCsrfProtectMiddleware(t *testing.T) {
	GlobalSessionStore = NewSessionStore()

	called := false
	handler := csrfProtect(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	csrfToken := generateCSRFToken()
	sessToken := GlobalSessionStore.Create("user-1", "alice", "USER", nil)
	sess := GlobalSessionStore.Get(sessToken)
	sess.CSRFToken = csrfToken

	t.Run("GET passes through without CSRF", func(t *testing.T) {
		called = false
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		handler(w, req)
		if !called {
			t.Error("GET should pass through CSRF middleware")
		}
	})

	t.Run("POST without CSRF token returns 403", func(t *testing.T) {
		called = false
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})
		w := httptest.NewRecorder()
		handler(w, req)
		if called {
			t.Error("POST without CSRF should not reach handler")
		}
		if w.Code != http.StatusForbidden {
			t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
		}
	})

	t.Run("POST with valid CSRF passes", func(t *testing.T) {
		called = false
		req := httptest.NewRequest(http.MethodPost, "/?csrf_token="+csrfToken, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: sessToken})
		w := httptest.NewRecorder()
		handler(w, req)
		if !called {
			t.Error("POST with valid CSRF should reach handler")
		}
	})
}
