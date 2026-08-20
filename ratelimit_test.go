package main

import (
	"testing"
	"time"
)

func TestRateLimiterAllow(t *testing.T) {
	rl := NewRateLimiter(5, 1*time.Minute)

	for i := 0; i < 5; i++ {
		if !rl.Allow("ip-1") {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}
}

func TestRateLimiterBlock(t *testing.T) {
	rl := NewRateLimiter(3, 1*time.Minute)

	for i := 0; i < 3; i++ {
		if !rl.Allow("ip-1") {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}

	if rl.Allow("ip-1") {
		t.Error("request should be blocked after exceeding limit")
	}
}

func TestRateLimiterWindow(t *testing.T) {
	rl := NewRateLimiter(2, 50*time.Millisecond)

	rl.Allow("ip-1")
	rl.Allow("ip-1")

	if rl.Allow("ip-1") {
		t.Error("should be blocked immediately after limit")
	}

	time.Sleep(60 * time.Millisecond)

	if !rl.Allow("ip-1") {
		t.Error("should be allowed after window expires")
	}
}

func TestRateLimiterSeparateKeys(t *testing.T) {
	rl := NewRateLimiter(2, 1*time.Minute)

	rl.Allow("ip-1")
	rl.Allow("ip-1")

	if rl.Allow("ip-1") {
		t.Error("ip-1 should be blocked")
	}

	if !rl.Allow("ip-2") {
		t.Error("ip-2 should be allowed (separate key)")
	}
}
