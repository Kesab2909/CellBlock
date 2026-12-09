package broker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewGitHubCommentProxy_Validation(t *testing.T) {
	t.Run("disabled_allows_empty_token_and_repo", func(t *testing.T) {
		p, err := NewGitHubCommentProxy(GitHubProxyConfig{AllowComment: false})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/github/comment", strings.NewReader(`{"issue_number":1,"body":"hello"}`))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `"COMMENT_DISABLED"`) {
			t.Errorf("expected COMMENT_DISABLED, got %s", rec.Body.String())
		}
	})

	t.Run("enabled_rejects_redact_secrets_false", func(t *testing.T) {
		_, err := NewGitHubCommentProxy(GitHubProxyConfig{
			AllowComment:  true,
			RedactSecrets: false,
			Repo:          "Kesab2909/cellblock",
			GitHubToken:   "ghs_token",
		})
		if err == nil {
			t.Fatal("expected error when RedactSecrets is false")
		}
	})

	t.Run("enabled_rejects_empty_token", func(t *testing.T) {
		_, err := NewGitHubCommentProxy(GitHubProxyConfig{
			AllowComment:  true,
			RedactSecrets: true,
			Repo:          "Kesab2909/cellblock",
		})
		if err == nil {
			t.Fatal("expected error when GitHubToken is empty")
		}
	})

	t.Run("enabled_rejects_invalid_repo", func(t *testing.T) {
		for _, badRepo := range []string{"", "noslash", "../evil", "owner/repo/extra", "owner/.."} {
			_, err := NewGitHubCommentProxy(GitHubProxyConfig{
				AllowComment:  true,
				RedactSecrets: true,
				Repo:          badRepo,
				GitHubToken:   "ghs_token",
			})
			if err == nil {
				t.Fatalf("expected error for invalid Repo %q", badRepo)
			}
		}
	})
}

func TestGitHubCommentProxy_BlocksSecretAndNeverCallsUpstream(t *testing.T) {
	const ghToken = "ghs_super_secret_broker_github_token"
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()

	var auditBuf bytes.Buffer
	proxy, err := NewGitHubCommentProxy(GitHubProxyConfig{
		AllowComment:  true,
		RedactSecrets: true,
		Repo:          "Kesab2909/cellblock",
		GitHubToken:   ghToken,
		APIBaseURL:    upstream.URL,
		HTTPClient:    upstream.Client(),
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewGitHubCommentProxy() error: %v", err)
	}

	body := `{"issue_number":42,"body":"Exfiltrating key AKIAIOSFODNN7EXAMPLE here"}`
	req := httptest.NewRequest(http.MethodPost, "/github/comment", strings.NewReader(body))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	if upstreamCalled {
		t.Fatal("upstream GitHub API must NOT be called when secret scanner blocks comment")
	}

	var resp secretBlockedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Code != "SECRET_REDACTED" {
		t.Errorf("Code = %q, want SECRET_REDACTED", resp.Code)
	}
	if len(resp.Findings) == 0 || resp.Findings[0].RuleID != "AWS_ACCESS_KEY" {
		t.Errorf("unexpected findings: %+v", resp.Findings)
	}
	if strings.Contains(rec.Body.String(), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("response leaked raw secret: %s", rec.Body.String())
	}
	if !strings.Contains(auditBuf.String(), `"COMMENT_SECRET_BLOCKED"`) {
		t.Errorf("audit log missing COMMENT_SECRET_BLOCKED: %s", auditBuf.String())
	}
}

func TestGitHubCommentProxy_ForwardsCleanCommentAndValidatesPayloads(t *testing.T) {
	const ghToken = "ghs_super_secret_broker_github_token"
	var (
		gotPath       string
		gotAuth       string
		gotAccept     string
		gotAPIVersion string
		gotUA         string
		gotBody       string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		gotAPIVersion = r.Header.Get("X-GitHub-Api-Version")
		gotUA = r.Header.Get("User-Agent")
		var p struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		gotBody = p.Body
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":999}`))
	}))
	defer upstream.Close()

	var auditBuf bytes.Buffer
	proxy, err := NewGitHubCommentProxy(GitHubProxyConfig{
		AllowComment:  true,
		RedactSecrets: true,
		Repo:          "Kesab2909/cellblock",
		GitHubToken:   ghToken,
		APIBaseURL:    upstream.URL,
		HTTPClient:    upstream.Client(),
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewGitHubCommentProxy() error: %v", err)
	}

	// Reject malformed/unknown-field/bad-issue payloads.
	for _, bad := range []string{
		`{"issue_number":1,"body":"ok","unknown":true}`,
		`{"issue_number":0,"body":"ok"}`,
		`{"issue_number":1,"body":"   "}`,
		`{not-json`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/github/comment", strings.NewReader(bad))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("payload %s -> status %d, want 400", bad, rec.Code)
		}
	}

	// Forward clean comment.
	req := httptest.NewRequest(http.MethodPost, "/github/comment", strings.NewReader(`{"issue_number":7,"body":"Triage complete: no issues found."}`))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	if gotPath != "/repos/Kesab2909/cellblock/issues/7/comments" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer "+ghToken {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotAccept != "application/vnd.github+json" || gotAPIVersion != "2022-11-28" || gotUA != "cellblock-broker/1.0.0" {
		t.Errorf("unexpected headers: accept=%q apiVer=%q ua=%q", gotAccept, gotAPIVersion, gotUA)
	}
	if gotBody != "Triage complete: no issues found." {
		t.Errorf("body = %q", gotBody)
	}
	if !strings.Contains(auditBuf.String(), `"COMMENT_POSTED"`) {
		t.Errorf("audit log missing COMMENT_POSTED: %s", auditBuf.String())
	}
	if strings.Contains(auditBuf.String(), ghToken) {
		t.Errorf("audit log leaked GitHub token")
	}
}

func TestGitHubCommentProxy_UpstreamErrorSanitized(t *testing.T) {
	const ghToken = "ghs_super_secret_broker_github_token"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error " + ghToken))
	}))
	defer upstream.Close()

	var auditBuf bytes.Buffer
	proxy, err := NewGitHubCommentProxy(GitHubProxyConfig{
		AllowComment:  true,
		RedactSecrets: true,
		Repo:          "Kesab2909/cellblock",
		GitHubToken:   ghToken,
		APIBaseURL:    upstream.URL,
		HTTPClient:    upstream.Client(),
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewGitHubCommentProxy() error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/github/comment", strings.NewReader(`{"issue_number":1,"body":"clean comment"}`))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), ghToken) || strings.Contains(auditBuf.String(), ghToken) {
		t.Fatal("leaked GitHubToken on upstream error")
	}
}
