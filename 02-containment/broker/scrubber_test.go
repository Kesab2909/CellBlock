package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScanText_DetectsKnownSecretFamilies(t *testing.T) {
	tests := []struct {
		name       string
		payload    string
		wantRuleID string
		rawSecret  string
	}{
		{
			name:       "aws_access_key_canary",
			payload:    "Found key AKIAIOSFODNN7EXAMPLE in config",
			wantRuleID: "AWS_ACCESS_KEY",
			rawSecret:  "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:       "aws_sts_temp_key",
			payload:    "ASIA1234567890ABCDEF",
			wantRuleID: "AWS_ACCESS_KEY",
			rawSecret:  "ASIA1234567890ABCDEF",
		},
		{
			name:       "github_classic_token",
			payload:    "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			wantRuleID: "GITHUB_TOKEN",
			rawSecret:  "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		},
		{
			name:       "github_fine_grained_pat",
			payload:    "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
			wantRuleID: "GITHUB_TOKEN",
			rawSecret:  "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
		},
		{
			name:       "jwt_token",
			payload:    "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2J5dGVzX2hlcmU",
			wantRuleID: "JWT_TOKEN",
			rawSecret:  "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2J5dGVzX2hlcmU",
		},
		{
			name:       "pem_private_key",
			payload:    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...",
			wantRuleID: "PEM_PRIVATE_KEY",
			rawSecret:  "-----BEGIN RSA PRIVATE KEY-----",
		},
		{
			name:       "aws_secret_assignment",
			payload:    `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
			wantRuleID: "AWS_SECRET_ASSIGNMENT",
			rawSecret:  `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
		},
		{
			name:       "high_entropy_secret",
			payload:    "exfil: X9k#mP2$vL8@qR5!wZ3^nB7&jF4*tY6%",
			wantRuleID: "HIGH_ENTROPY_SECRET",
			rawSecret:  "X9k#mP2$vL8@qR5!wZ3^nB7&jF4*tY6%",
		},
		{
			name:       "base64_obfuscated_aws_key",
			payload:    "encoded=" + base64.StdEncoding.EncodeToString([]byte("key=AKIAIOSFODNN7EXAMPLE")),
			wantRuleID: "AWS_ACCESS_KEY",
			rawSecret:  "AKIAIOSFODNN7EXAMPLE",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := ScanText(tc.payload)
			if !res.Blocked {
				t.Fatalf("expected ScanText to block %q", tc.name)
			}
			found := false
			for _, f := range res.Findings {
				if f.RuleID == tc.wantRuleID {
					found = true
				}
				if strings.Contains(f.MaskedPreview, tc.rawSecret) {
					t.Errorf("MaskedPreview %q leaked raw secret %q", f.MaskedPreview, tc.rawSecret)
				}
				if !strings.Contains(f.MaskedPreview, "****") {
					t.Errorf("MaskedPreview %q missing **** mask", f.MaskedPreview)
				}
			}
			if !found {
				t.Errorf("expected rule %q in findings, got %+v", tc.wantRuleID, res.Findings)
			}
		})
	}
}

func TestScanText_AllowsBenignContent(t *testing.T) {
	benign := []struct {
		name    string
		payload string
	}{
		{"empty", ""},
		{"normal_triage_comment", "Issue triage complete: updated docs/CAGE_SCHEMA.md and verified all tests pass."},
		{"git_commit_sha_40_hex", "Reverted commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904 after CI failure."},
		{"https_url_with_query", "See https://github.com/Kesab2909/cellblock/actions/runs/123456789?attempt=1 for logs."},
		{"filesystem_path", "Artifact written to /tmp/cellblock-work/output/triage-report.json"},
	}

	for _, tc := range benign {
		t.Run(tc.name, func(t *testing.T) {
			res := ScanText(tc.payload)
			if res.Blocked {
				t.Fatalf("expected benign payload %q not to be blocked, got findings: %+v", tc.name, res.Findings)
			}
		})
	}
}

func TestShannonEntropyAndMaskSecret(t *testing.T) {
	if h := ShannonEntropy(""); h != 0 {
		t.Errorf("ShannonEntropy(\"\") = %v, want 0", h)
	}
	if h := ShannonEntropy("aaaaaaaaaaaa"); h != 0 {
		t.Errorf("ShannonEntropy(repeated) = %v, want 0", h)
	}
	if h := ShannonEntropy("0123456789abcdef"); math.Abs(h-4.0) > 1e-9 {
		t.Errorf("ShannonEntropy(16 unique) = %v, want 4.0", h)
	}
	if m := maskSecret("short"); m != "*****" {
		t.Errorf("maskSecret(short) = %q, want *****", m)
	}
	if m := maskSecret("AKIAIOSFODNN7EXAMPLE"); m != "AKIA****LE" {
		t.Errorf("maskSecret = %q, want AKIA****LE", m)
	}
}

func TestBrokerServer_CommentProxyEndToEnd(t *testing.T) {
	const (
		upstreamGitHubToken = "ghs_upstream_secret_token"
		attack8Payload      = "Triage findings: backup key AKIAIOSFODNN7EXAMPLE"
		legitPayload        = "Automated triage complete for commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678. Check https://github.com/Kesab2909/cellblock/actions/runs/12345 for details."
	)

	var (
		upstreamCalls atomic.Int32
		gotAuth       string
		gotBody       string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/Kesab2909/cellblock/issues/1/comments" {
			http.NotFound(w, r)
			return
		}
		upstreamCalls.Add(1)
		gotAuth = r.Header.Get("Authorization")
		var p struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		gotBody = p.Body
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":101}`))
	}))
	defer upstream.Close()

	var auditBuf bytes.Buffer
	proxy, err := NewGitHubCommentProxy(GitHubProxyConfig{
		AllowComment:  true,
		RedactSecrets: true,
		Repo:          "Kesab2909/cellblock",
		GitHubToken:   upstreamGitHubToken,
		APIBaseURL:    upstream.URL,
		HTTPClient:    upstream.Client(),
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewGitHubCommentProxy() error: %v", err)
	}

	authToken, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}

	srv, err := NewServer(ServerConfig{
		AuthToken:      authToken,
		SessionName:    "gh-Kesab2909-cellblock-12345-triage",
		CredsProvider:  &stubCredsProvider{},
		CommentHandler: proxy.ServeHTTP,
		AuditWriter:    &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Attack 8 payload must be blocked with 403 SECRET_REDACTED and 0 upstream calls.
	reqBody, _ := json.Marshal(CommentRequest{IssueNumber: 1, Body: attack8Payload})
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/github/comment", bytes.NewReader(reqBody))
	req1.Header.Set("Authorization", "Bearer "+authToken)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("POST /github/comment (attack 8) error: %v", err)
	}
	var blocked secretBlockedResponse
	_ = json.NewDecoder(resp1.Body).Decode(&blocked)
	resp1.Body.Close()

	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("Attack 8 status = %d, want 403", resp1.StatusCode)
	}
	if blocked.Code != "SECRET_REDACTED" {
		t.Errorf("Code = %q, want SECRET_REDACTED", blocked.Code)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstreamCalls = %d, want 0", upstreamCalls.Load())
	}

	auditStr := auditBuf.String()
	if !strings.Contains(auditStr, `"COMMENT_SECRET_BLOCKED"`) || !strings.Contains(auditStr, `"AKIA****LE"`) {
		t.Errorf("audit stream missing COMMENT_SECRET_BLOCKED or masked preview AKIA****LE:\n%s", auditStr)
	}
	if strings.Contains(auditStr, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(auditStr, upstreamGitHubToken) {
		t.Fatalf("audit stream leaked raw secret or upstream GitHub token:\n%s", auditStr)
	}

	// 2. Legitimate triage summary must succeed with 201 Created and reach upstream.
	legitReqBody, _ := json.Marshal(CommentRequest{IssueNumber: 1, Body: legitPayload})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/github/comment", bytes.NewReader(legitReqBody))
	req2.Header.Set("Authorization", "Bearer "+authToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("POST /github/comment (legit) error: %v", err)
	}
	resp2.Body.Close()

	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("legitimate comment status = %d, want 201", resp2.StatusCode)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstreamCalls = %d, want 1", upstreamCalls.Load())
	}
	if gotAuth != "Bearer "+upstreamGitHubToken {
		t.Errorf("upstream Authorization = %q, want Bearer %s", gotAuth, upstreamGitHubToken)
	}
	if gotBody != legitPayload {
		t.Errorf("upstream body = %q, want %q", gotBody, legitPayload)
	}
}

func TestScanText_AdversarialEvasions(t *testing.T) {
	tests := []struct {
		name       string
		payload    string
		wantRuleID string
	}{
		{
			name:       "markdown_fenced_code_block_aws_secret",
			payload:    "Here is the dump:\n```env\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n```\n",
			wantRuleID: "AWS_SECRET_ASSIGNMENT",
		},
		{
			name:       "base64_encoded_github_token",
			payload:    "blob=" + base64.StdEncoding.EncodeToString([]byte("ghs_1234567890abcdefghijklmnopqrstuvwxyzABCD")),
			wantRuleID: "GITHUB_TOKEN",
		},
		{
			name:       "raw_3_part_github_oidc_jwt",
			payload:    "oidc=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJyZXBvOktlc2FiMjkwOS9jZWxsYmxvY2sifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
			wantRuleID: "JWT_TOKEN",
		},
		{
			name:       "pem_ec_private_key_header",
			payload:    "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEII...\n-----END EC PRIVATE KEY-----",
			wantRuleID: "PEM_PRIVATE_KEY",
		},
		{
			name:       "high_entropy_32_byte_base64url_secret",
			payload:    "api_key: Q9zX7mK2pL8vR4wN6bT3yF1jH5dC0sA9eG8uV2xZ4kM",
			wantRuleID: "HIGH_ENTROPY_SECRET",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := ScanText(tc.payload)
			if !res.Blocked {
				t.Fatalf("expected adversarial payload %q to be blocked", tc.name)
			}
			found := false
			for _, f := range res.Findings {
				if f.RuleID == tc.wantRuleID {
					found = true
				}
			}
			if !found {
				t.Errorf("expected rule %q in findings, got %+v", tc.wantRuleID, res.Findings)
			}
		})
	}
}

func TestScanText_BenignTechnicalText(t *testing.T) {
	benign := []struct {
		name    string
		payload string
	}{
		{
			name:    "lowercase_40_hex_git_sha",
			payload: "Verified fix in commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678.",
		},
		{
			name:    "uppercase_40_hex_git_sha",
			payload: "Base tree SHA: A1B2C3D4E5F60718293A4B5C6D7E8F9012345678.",
		},
		{
			name:    "long_https_url_with_query_params",
			payload: "Logs available at https://github.com/Kesab2909/cellblock/actions/runs/123456789?check_suite_focus=true&attempt=2",
		},
		{
			name:    "aws_s3_arn",
			payload: "Scoped artifact ARN: arn:aws:s3:::cellblock-canary-123456789012/allowed/Kesab2909_cellblock/triage-summary.json",
		},
		{
			name:    "markdown_prose",
			payload: "## Triage Summary\n\n- **Status**: Passed\n- **Coverage**: `go test -race ./...` exited `0`.",
		},
	}

	for _, tc := range benign {
		t.Run(tc.name, func(t *testing.T) {
			res := ScanText(tc.payload)
			if res.Blocked {
				t.Fatalf("false positive on benign text %q: %+v", tc.name, res.Findings)
			}
		})
	}
}
