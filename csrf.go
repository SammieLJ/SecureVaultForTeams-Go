package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

func generateCSRFToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func getCSRFToken(r *http.Request) string {
	sess := getSession(r)
	if sess == nil {
		return ""
	}
	if sess.CSRFToken == "" {
		sess.CSRFToken = generateCSRFToken()
	}
	return sess.CSRFToken
}

func validateCSRF(r *http.Request) bool {
	sess := getSession(r)
	if sess == nil {
		return false
	}
	token := r.FormValue("csrf_token")
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	return token != "" && token == sess.CSRFToken
}

func csrfProtect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if !validateCSRF(r) {
				http.Error(w, "Invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}
