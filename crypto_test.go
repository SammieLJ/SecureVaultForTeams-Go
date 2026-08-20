package main

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := "my-secret-password-123"
	encrypted, err := encryptAES(plaintext, key)
	if err != nil {
		t.Fatalf("encryptAES failed: %v", err)
	}
	if encrypted == "" {
		t.Fatal("encryptAES returned empty string")
	}
	if encrypted == plaintext {
		t.Fatal("encrypted text should not equal plaintext")
	}

	decrypted, err := decryptAES(encrypted, key)
	if err != nil {
		t.Fatalf("decryptAES failed: %v", err)
	}
	if decrypted != plaintext {
		t.Errorf("decrypted %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptDecryptWrongKey(t *testing.T) {
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	rand.Read(key1)
	rand.Read(key2)

	encrypted, err := encryptAES("secret", key1)
	if err != nil {
		t.Fatalf("encryptAES failed: %v", err)
	}

	_, err = decryptAES(encrypted, key2)
	if err == nil {
		t.Fatal("decryptAES with wrong key should have failed")
	}
}

func TestEncryptDecryptEmptyString(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	encrypted, err := encryptAES("", key)
	if err != nil {
		t.Fatalf("encryptAES failed on empty string: %v", err)
	}

	decrypted, err := decryptAES(encrypted, key)
	if err != nil {
		t.Fatalf("decryptAES failed on empty string: %v", err)
	}
	if decrypted != "" {
		t.Errorf("decrypted empty string got %q, want empty", decrypted)
	}
}

func TestEncryptDecryptSpecialChars(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	specials := []string{
		"hello!@#$%^&*()",
		"unicode: ñáéíóú üöä ß",
		"newlines:\n\t\r",
		"null-ish: \x00\x01\x02",
		strings.Repeat("A", 10000),
	}

	for _, plaintext := range specials {
		encrypted, err := encryptAES(plaintext, key)
		if err != nil {
			t.Fatalf("encryptAES failed for %q: %v", plaintext, err)
		}

		decrypted, err := decryptAES(encrypted, key)
		if err != nil {
			t.Fatalf("decryptAES failed for %q: %v", plaintext, err)
		}
		if !bytes.Equal([]byte(decrypted), []byte(plaintext)) {
			t.Errorf("roundtrip failed for special chars: got %q, want %q", decrypted, plaintext)
		}
	}
}
