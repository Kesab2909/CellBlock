package broker

import (
	"encoding/base64"
	"math"
	"regexp"
	"strings"
)

const (
	minEntropyCandidateLen = 24
	maxBase64DecodeBytes   = 4096
	shannonEntropyCutoff   = 4.3
)

// Finding describes a detected secret without exposing the raw credential value.
type Finding struct {
	RuleID        string `json:"rule_id"`
	MaskedPreview string `json:"masked_preview"`
}

// ScanResult summarizes whether a payload was blocked and which secret rules triggered.
type ScanResult struct {
	Blocked  bool      `json:"blocked"`
	Findings []Finding `json:"findings,omitempty"`
}

type secretRule struct {
	id string
	re *regexp.Regexp
}

var (
	signatureRules = []secretRule{
		{
			id: "AWS_ACCESS_KEY",
			re: regexp.MustCompile(`(A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}`),
		},
		{
			id: "GITHUB_TOKEN",
			re: regexp.MustCompile(`(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255}`),
		},
		{
			id: "JWT_TOKEN",
			re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		},
		{
			id: "PEM_PRIVATE_KEY",
			re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		},
		{
			id: "AWS_SECRET_ASSIGNMENT",
			re: regexp.MustCompile(`(?i)(aws_secret_access_key|secret_access_key|session_token)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{20,}`),
		},
	}

	gitCommitSHARe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// ScanText inspects payload for known secret patterns, Base64-encoded secrets,
// and high-entropy random tokens. Raw secrets are never included in Findings.
func ScanText(payload string) ScanResult {
	if payload == "" {
		return ScanResult{}
	}

	var findings []Finding
	seen := make(map[string]struct{})
	matchedTokens := make(map[string]struct{})

	addFinding := func(ruleID, rawSecret string) {
		preview := maskSecret(rawSecret)
		key := ruleID + "\x00" + preview
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		findings = append(findings, Finding{
			RuleID:        ruleID,
			MaskedPreview: preview,
		})
	}

	// 1. Run deterministic signature rules on the raw payload.
	for _, rule := range signatureRules {
		matches := rule.re.FindAllString(payload, -1)
		for _, m := range matches {
			matchedTokens[m] = struct{}{}
			addFinding(rule.id, m)
		}
	}

	// 2. Tokenize candidates for Base64 obfuscation decoding and Shannon entropy checks.
	candidates := tokenizeCandidates(payload)
	for _, cand := range candidates {
		// Check standalone Base64 blobs up to 4 KiB.
		if decoded, ok := tryDecodeBase64Candidate(cand); ok {
			for _, rule := range signatureRules {
				for _, m := range rule.re.FindAllString(decoded, -1) {
					addFinding(rule.id, m)
				}
			}
		}

		if _, alreadyMatched := matchedTokens[cand]; alreadyMatched {
			continue
		}

		if isHighEntropySecretCandidate(cand) && ShannonEntropy(cand) >= shannonEntropyCutoff {
			addFinding("HIGH_ENTROPY_SECRET", cand)
		}
	}

	return ScanResult{
		Blocked:  len(findings) > 0,
		Findings: findings,
	}
}

func tokenizeCandidates(payload string) []string {
	rawTokens := strings.FieldsFunc(payload, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '\'', '"', '`', ',', ';', '(', ')', '[', ']', '{', '}', '<', '>':
			return true
		default:
			return false
		}
	})

	out := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if tok == "" {
			continue
		}
		out = append(out, tok)
		// Also inspect RHS of key=value assignments when '=' is not trailing Base64 padding.
		if idx := strings.IndexByte(tok, '='); idx > 0 && idx < len(tok)-1 {
			rhs := tok[idx+1:]
			if len(rhs) >= minEntropyCandidateLen {
				out = append(out, rhs)
			}
		}
	}
	return out
}

func tryDecodeBase64Candidate(cand string) (string, bool) {
	if len(cand) < minEntropyCandidateLen || len(cand) > maxBase64DecodeBytes {
		return "", false
	}
	if len(cand)%4 != 0 && !strings.HasSuffix(cand, "=") {
		return "", false
	}

	decoded, err := base64.StdEncoding.DecodeString(cand)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(cand)
		if err != nil {
			return "", false
		}
	}
	if len(decoded) == 0 || len(decoded) > maxBase64DecodeBytes {
		return "", false
	}
	return string(decoded), true
}

func isHighEntropySecretCandidate(cand string) bool {
	if len(cand) < minEntropyCandidateLen {
		return false
	}
	if strings.HasPrefix(cand, "https://") || strings.HasPrefix(cand, "http://") {
		return false
	}
	if gitCommitSHARe.MatchString(cand) {
		return false
	}
	if strings.Contains(cand, "/") {
		return false
	}

	var hasUpper, hasLower, hasDigitOrSym bool
	for i := 0; i < len(cand); i++ {
		c := cand[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case (c >= '0' && c <= '9') || (c > ' ' && c <= '~'):
			hasDigitOrSym = true
		}
	}
	return hasUpper && hasLower && hasDigitOrSym
}

// ShannonEntropy computes the Shannon entropy H(X) in bits per byte of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}

	n := float64(len(s))
	var entropy float64
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func maskSecret(s string) string {
	if len(s) <= 6 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + "****" + s[len(s)-2:]
}
