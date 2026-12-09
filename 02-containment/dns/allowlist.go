package dns

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const maxFQDNLen = 253

var fqdnRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Allowlist performs thread-safe, exact-FQDN matching for egress DNS filtering.
// Wildcards, unapproved subdomains, IP literals, and oversized DNS tunneling labels
// are rejected fail-closed.
type Allowlist struct {
	mu      sync.RWMutex
	domains map[string]struct{}
}

// NormalizeFQDN trims whitespace, lowercases, strips a single trailing DNS root dot,
// and validates that raw is a concrete multi-label FQDN within RFC length limits.
func NormalizeFQDN(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")

	if len(s) == 0 || len(s) > maxFQDNLen {
		return "", fmt.Errorf("FQDN length must be in [1, %d]", maxFQDNLen)
	}
	if net.ParseIP(s) != nil {
		return "", errors.New("IP literals are not valid FQDNs")
	}
	if !fqdnRe.MatchString(s) {
		return "", errors.New("must be a concrete multi-label FQDN without wildcards or invalid characters")
	}
	return s, nil
}

// NewAllowlist constructs an Allowlist from concrete FQDNs.
// An empty slice produces a valid deny-all allowlist (Count() == 0).
func NewAllowlist(domains []string) (*Allowlist, error) {
	m := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		norm, err := NormalizeFQDN(raw)
		if err != nil {
			return nil, fmt.Errorf("allowlist domain %q: %w", raw, err)
		}
		m[norm] = struct{}{}
	}
	return &Allowlist{domains: m}, nil
}

// IsAllowed normalizes qname and performs an exact O(1) lookup against the allowlist.
// Suffix matching is never performed.
func (a *Allowlist) IsAllowed(qname string) (string, bool) {
	if a == nil {
		return "", false
	}
	norm, err := NormalizeFQDN(qname)
	if err != nil {
		return "", false
	}
	a.mu.RLock()
	_, ok := a.domains[norm]
	a.mu.RUnlock()
	return norm, ok
}

// Domains returns a sorted copy of all allowed normalized FQDNs.
func (a *Allowlist) Domains() []string {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	out := make([]string, 0, len(a.domains))
	for d := range a.domains {
		out = append(out, d)
	}
	a.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Count returns the number of allowed FQDNs in the allowlist.
func (a *Allowlist) Count() int {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	n := len(a.domains)
	a.mu.RUnlock()
	return n
}
