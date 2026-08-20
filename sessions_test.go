package main

import (
	"testing"
)

func TestSessionCreateAndGet(t *testing.T) {
	store := NewSessionStore()

	token := store.Create("user-1", "alice", "USER", []string{"team-1", "team-2"})
	if token == "" {
		t.Fatal("Create returned empty token")
	}

	sess := store.Get(token)
	if sess == nil {
		t.Fatal("Get returned nil for existing session")
	}
	if sess.UserID != "user-1" {
		t.Errorf("UserID = %q, want %q", sess.UserID, "user-1")
	}
	if sess.Username != "alice" {
		t.Errorf("Username = %q, want %q", sess.Username, "alice")
	}
	if sess.Role != "USER" {
		t.Errorf("Role = %q, want %q", sess.Role, "USER")
	}
	if len(sess.TeamIDs) != 2 || sess.TeamIDs[0] != "team-1" || sess.TeamIDs[1] != "team-2" {
		t.Errorf("TeamIDs = %v, want [team-1 team-2]", sess.TeamIDs)
	}
}

func TestSessionDelete(t *testing.T) {
	store := NewSessionStore()

	token := store.Create("user-1", "alice", "USER", nil)
	if store.Get(token) == nil {
		t.Fatal("session should exist before delete")
	}

	store.Delete(token)
	if store.Get(token) != nil {
		t.Error("session should be nil after delete")
	}
}

func TestSessionSetBlackcodeVerified(t *testing.T) {
	store := NewSessionStore()

	token := store.Create("user-1", "alice", "ADMIN", nil)

	sess := store.Get(token)
	if sess.BlackcodeVerified {
		t.Error("BlackcodeVerified should be false initially")
	}

	store.SetBlackcodeVerified(token, true)
	sess = store.Get(token)
	if !sess.BlackcodeVerified {
		t.Error("BlackcodeVerified should be true after SetBlackcodeVerified(true)")
	}

	store.SetBlackcodeVerified(token, false)
	sess = store.Get(token)
	if sess.BlackcodeVerified {
		t.Error("BlackcodeVerified should be false after SetBlackcodeVerified(false)")
	}
}

func TestSessionGetNonexistent(t *testing.T) {
	store := NewSessionStore()

	sess := store.Get("nonexistent-token-abc123")
	if sess != nil {
		t.Error("Get should return nil for nonexistent token")
	}
}

func TestSessionCreateUnique(t *testing.T) {
	store := NewSessionStore()

	t1 := store.Create("user-1", "alice", "USER", nil)
	t2 := store.Create("user-2", "bob", "ADMIN", nil)

	if t1 == t2 {
		t.Error("two sessions should have different tokens")
	}
	if store.Get(t1) == nil || store.Get(t2) == nil {
		t.Error("both sessions should be retrievable")
	}
}
