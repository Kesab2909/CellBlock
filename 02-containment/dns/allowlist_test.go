package dns

import (
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestNewAllowlist_RejectsInvalidDomains(t *testing.T) {
	invalid := []string{
		"*.amazonaws.com",
		"169.254.169.254",
		"localhost",
		"",
		"   ",
		"https://api.anthropic.com",
		"api.anthropic.com:443",
		"example.com..",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "com", // > 253 chars
	}

	for _, dom := range invalid {
		t.Run(dom, func(t *testing.T) {
			if _, err := NewAllowlist([]string{dom}); err == nil {
				t.Fatalf("expected NewAllowlist(%q) to fail closed", dom)
			}
		})
	}
}

func TestAllowlist_EmptyDenyAll(t *testing.T) {
	al, err := NewAllowlist(nil)
	if err != nil {
		t.Fatalf("NewAllowlist(nil) unexpected error: %v", err)
	}
	if al.Count() != 0 {
		t.Errorf("Count() = %d, want 0", al.Count())
	}
	if len(al.Domains()) != 0 {
		t.Errorf("Domains() = %v, want empty", al.Domains())
	}
	if _, ok := al.IsAllowed("api.anthropic.com"); ok {
		t.Error("expected deny-all allowlist to reject all queries")
	}
}

func TestAllowlist_ExactMatchAndNormalization(t *testing.T) {
	al, err := NewAllowlist([]string{
		"s3.us-east-1.amazonaws.com",
		"API.Anthropic.COM.",
		"s3.us-east-1.amazonaws.com", // duplicate should deduplicate cleanly
	})
	if err != nil {
		t.Fatalf("NewAllowlist() unexpected error: %v", err)
	}

	if al.Count() != 2 {
		t.Errorf("Count() = %d, want 2", al.Count())
	}
	wantDomains := []string{"api.anthropic.com", "s3.us-east-1.amazonaws.com"}
	if got := al.Domains(); !reflect.DeepEqual(got, wantDomains) {
		t.Errorf("Domains() = %v, want %v", got, wantDomains)
	}

	tests := []struct {
		qname    string
		wantNorm string
		wantOK   bool
	}{
		{"S3.US-EAST-1.AMAZONAWS.COM.", "s3.us-east-1.amazonaws.com", true},
		{"  api.anthropic.com. ", "api.anthropic.com", true},
		{"attacker.s3.us-east-1.amazonaws.com", "attacker.s3.us-east-1.amazonaws.com", false},
		{"s3.us-west-2.amazonaws.com", "s3.us-west-2.amazonaws.com", false},
		{"*.amazonaws.com", "", false},
		{"169.254.169.254", "", false},
		{strings.Repeat("a", 64) + ".s3.us-east-1.amazonaws.com", "", false},
		{strings.Repeat("x.", 127) + "com", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.qname, func(t *testing.T) {
			norm, ok := al.IsAllowed(tc.qname)
			if ok != tc.wantOK {
				t.Fatalf("IsAllowed(%q) ok = %v, want %v", tc.qname, ok, tc.wantOK)
			}
			if norm != tc.wantNorm {
				t.Errorf("IsAllowed(%q) norm = %q, want %q", tc.qname, norm, tc.wantNorm)
			}
		})
	}
}

func TestAllowlist_ConcurrentReads(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com", "s3.us-east-1.amazonaws.com"})
	if err != nil {
		t.Fatalf("NewAllowlist() error: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := al.IsAllowed("API.ANTHROPIC.COM."); !ok {
				t.Error("expected concurrent IsAllowed to return true")
			}
			if _, ok := al.IsAllowed("evil.api.anthropic.com"); ok {
				t.Error("expected concurrent IsAllowed on subdomain to return false")
			}
			_ = al.Domains()
			_ = al.Count()
		}()
	}
	wg.Wait()
}
