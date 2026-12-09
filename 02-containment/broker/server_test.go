package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/policy"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
)

type stubCredsProvider struct {
	creds *ECSCredentialsResponse
	err   error
	panic bool
}

func (s *stubCredsProvider) GetCredentials(_ context.Context) (*ECSCredentialsResponse, error) {
	if s.panic {
		panic("simulated runtime panic")
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.creds, nil
}

func TestGenerateAuthTokenAndNewServerValidation(t *testing.T) {
	tok, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}
	if len(tok) != 64 {
		t.Errorf("token len = %d, want 64 hex chars", len(tok))
	}

	if _, err := NewServer(ServerConfig{AuthToken: "short", CredsProvider: &stubCredsProvider{}}); err == nil {
		t.Fatal("expected NewServer to reject AuthToken < 16 chars")
	}
	if _, err := NewServer(ServerConfig{AuthToken: tok, CredsProvider: nil}); err == nil {
		t.Fatal("expected NewServer to reject nil CredsProvider")
	}

	srv, err := NewServer(ServerConfig{
		AuthToken:     tok,
		CredsProvider: &stubCredsProvider{},
	})
	if err != nil {
		t.Fatalf("NewServer() unexpected error: %v", err)
	}
	if srv.httpServer.ReadHeaderTimeout != 3*time.Second || srv.httpServer.MaxHeaderBytes != 16*1024 {
		t.Errorf("unexpected HTTP server hardening: %+v", srv.httpServer)
	}
}

func TestServer_HealthzCredsAuthAndAudit(t *testing.T) {
	const authToken = "0123456789abcdef0123456789abcdef"
	var auditBuf bytes.Buffer

	prov := &stubCredsProvider{
		creds: &ECSCredentialsResponse{
			AccessKeyId:     "ASIAEXAMPLE123",
			SecretAccessKey: "super-secret-key-do-not-log",
			Token:           "super-secret-session-token",
			Expiration:      "2026-12-08T20:15:00Z",
			RoleArn:         "arn:aws:iam::123456789012:role/cellblock",
		},
	}

	srv, err := NewServer(ServerConfig{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     authToken,
		SessionName:   "gh-repo-1-task",
		CredsProvider: prov,
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /healthz works unauthenticated.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", resp.StatusCode)
	}

	// 2. /creds without or with wrong Authorization returns 401.
	for _, authHdr := range []string{"", "wrong-token", "Bearer wrong-token"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/creds", nil)
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /creds error: %v", err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET /creds (auth=%q) status = %d, want 401", authHdr, r.StatusCode)
		}
	}

	// 3. /creds accepts both raw token (ECS SDK protocol) and Bearer token.
	for _, authHdr := range []string{authToken, "Bearer " + authToken} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/creds", nil)
		req.Header.Set("Authorization", authHdr)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /creds error: %v", err)
		}
		if r.StatusCode != http.StatusOK {
			r.Body.Close()
			t.Fatalf("GET /creds (auth=%q) status = %d, want 200", authHdr, r.StatusCode)
		}
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("missing no-cache headers: Cache-Control=%q Pragma=%q", r.Header.Get("Cache-Control"), r.Header.Get("Pragma"))
		}
		var out ECSCredentialsResponse
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			r.Body.Close()
			t.Fatalf("decode /creds response: %v", err)
		}
		r.Body.Close()
		if out.AccessKeyId != "ASIAEXAMPLE123" {
			t.Errorf("AccessKeyId = %q", out.AccessKeyId)
		}
	}

	// 4. POST /creds returns 405 Method Not Allowed.
	req405, _ := http.NewRequest(http.MethodPost, ts.URL+"/creds", nil)
	req405.Header.Set("Authorization", authToken)
	r405, err := http.DefaultClient.Do(req405)
	if err != nil {
		t.Fatalf("POST /creds error: %v", err)
	}
	r405.Body.Close()
	if r405.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /creds status = %d, want 405", r405.StatusCode)
	}

	// 5. POST /github/comment returns 403 COMMENT_DISABLED when handler is nil.
	reqCmt, _ := http.NewRequest(http.MethodPost, ts.URL+"/github/comment", nil)
	reqCmt.Header.Set("Authorization", authToken)
	rCmt, err := http.DefaultClient.Do(reqCmt)
	if err != nil {
		t.Fatalf("POST /github/comment error: %v", err)
	}
	rCmt.Body.Close()
	if rCmt.StatusCode != http.StatusForbidden {
		t.Errorf("POST /github/comment status = %d, want 403", rCmt.StatusCode)
	}

	// 6. Audit logs must never contain secrets.
	auditStr := auditBuf.String()
	if !strings.Contains(auditStr, `"AUTH_DENIED"`) || !strings.Contains(auditStr, `"CREDS_VENDED"`) {
		t.Errorf("audit log missing expected events:\n%s", auditStr)
	}
	for _, secret := range []string{"super-secret-key-do-not-log", "super-secret-session-token", authToken} {
		if strings.Contains(auditStr, secret) {
			t.Errorf("audit log leaked secret %q", secret)
		}
	}
}

func TestServer_PanicRecoveryAndSTSError(t *testing.T) {
	const authToken = "0123456789abcdef0123456789abcdef"

	t.Run("sts_error_returns_502", func(t *testing.T) {
		srv, err := NewServer(ServerConfig{
			AuthToken:     authToken,
			CredsProvider: &stubCredsProvider{err: errors.New("sts down")},
		})
		if err != nil {
			t.Fatalf("NewServer() error: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/creds", nil)
		req.Header.Set("Authorization", authToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", rec.Code)
		}
	})

	t.Run("panic_recovered_returns_500", func(t *testing.T) {
		var auditBuf bytes.Buffer
		srv, err := NewServer(ServerConfig{
			AuthToken:     authToken,
			CredsProvider: &stubCredsProvider{panic: true},
			AuditWriter:   &auditBuf,
		})
		if err != nil {
			t.Fatalf("NewServer() error: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/creds", nil)
		req.Header.Set("Authorization", authToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("status = %d, want 500", rec.Code)
		}
		if !strings.Contains(auditBuf.String(), `"PANIC_RECOVERED"`) {
			t.Errorf("expected PANIC_RECOVERED in audit log, got %s", auditBuf.String())
		}
	})
}

func compileTestPolicy(t *testing.T) *policy.CompiledPolicy {
	t.Helper()
	yml := `version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 300
aws:
  region: "us-east-1"
  permissions:
    - effect: "Allow"
      actions:
        - "s3:GetObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
network:
  allow_domains:
    - "api.anthropic.com"
`
	spec, err := policy.ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("ParseAndValidate() error: %v", err)
	}
	compiled, err := policy.Compile(spec, policy.RuntimeContext{
		Repo:  "Kesab2909/cellblock",
		RunID: "424242",
	}, nil)
	if err != nil {
		t.Fatalf("Compile() error: %v", err)
	}
	return compiled
}

func TestBrokerEndToEnd_AWSSDKv2DefaultChain(t *testing.T) {
	ctx := context.Background()
	compiled := compileTestPolicy(t)

	// 1. Mock GitHub OIDC endpoint.
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("audience") != DefaultOIDCAudience {
			http.Error(w, "bad audience", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":1,"value":"` + testSampleJWT + `"}`))
	}))
	defer oidcSrv.Close()

	oidcClient := &GitHubOIDCClient{
		requestURL:        oidcSrv.URL + "/_apis/oidc/token?api-version=2.0",
		requestToken:      "gh-actions-oidc-request-token",
		httpClient:        oidcSrv.Client(),
		allowInsecureHTTP: true,
	}

	// 2. Mock STS client + real CredentialMinter with future expiration.
	stsCli := &stubSTSClient{
		expFn: func(_ int32) time.Time {
			return time.Now().UTC().Add(15 * time.Minute)
		},
	}
	const roleARN = "arn:aws:iam::123456789012:role/cellblock-agent"
	minter, err := NewCredentialMinter(roleARN, oidcClient, stsCli, compiled)
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}

	// 3. Real broker HTTP server.
	authToken, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}
	var auditBuf bytes.Buffer
	srv, err := NewServer(ServerConfig{
		AuthToken:     authToken,
		SessionName:   compiled.RoleSessionName,
		CredsProvider: minter,
		AuditWriter:   &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 4. Configure standard AWS ECS Container Credentials env vars for AWS SDK v2,
	// isolating the test from any ambient ~/.aws/config or profile in the host environment.
	emptyDir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(emptyDir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(emptyDir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", ts.URL+"/creds")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", authToken)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatalf("config.LoadDefaultConfig() error: %v", err)
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		t.Fatalf("cfg.Credentials.Retrieve() error: %v", err)
	}
	if creds.AccessKeyID != "ASIAEXAMPLE0001" {
		t.Errorf("AccessKeyID = %q, want ASIAEXAMPLE0001", creds.AccessKeyID)
	}
	if creds.SecretAccessKey != "secret-access-key-value" {
		t.Errorf("SecretAccessKey = %q", creds.SecretAccessKey)
	}
	if creds.SessionToken != "session-token-value" {
		t.Errorf("SessionToken = %q", creds.SessionToken)
	}
	if !creds.CanExpire {
		t.Errorf("expected CanExpire == true")
	}
	if aws.ToString(stsCli.inputs[0].Policy) != compiled.InlinePolicyJSON {
		t.Errorf("STS Policy mismatch:\ngot:  %s\nwant: %s", aws.ToString(stsCli.inputs[0].Policy), compiled.InlinePolicyJSON)
	}
	if !strings.Contains(auditBuf.String(), `"CREDS_VENDED"`) {
		t.Errorf("expected CREDS_VENDED audit event, got %s", auditBuf.String())
	}
}

func TestBrokerEndToEnd_AWSSDKv2RejectsWrongAuthToken(t *testing.T) {
	ctx := context.Background()
	authToken, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}

	var auditBuf bytes.Buffer
	srv, err := NewServer(ServerConfig{
		AuthToken: authToken,
		CredsProvider: &stubCredsProvider{
			creds: &ECSCredentialsResponse{
				AccessKeyId:     "ASIAEXAMPLE999",
				SecretAccessKey: "secret",
				Token:           "token",
				Expiration:      time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			},
		},
		AuditWriter: &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	emptyDir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(emptyDir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(emptyDir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", ts.URL+"/creds")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "wrong-token-value-1234567890")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatalf("config.LoadDefaultConfig() error: %v", err)
	}

	if _, err := cfg.Credentials.Retrieve(ctx); err == nil {
		t.Fatal("expected AWS SDK v2 Retrieve() to fail when AWS_CONTAINER_AUTHORIZATION_TOKEN is wrong")
	}
	if !strings.Contains(auditBuf.String(), `"AUTH_DENIED"`) {
		t.Errorf("expected AUTH_DENIED in audit stream, got %s", auditBuf.String())
	}
}

func TestBrokerListenAndServe_GracefulShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	authToken, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}
	srv, err := NewServer(ServerConfig{
		ListenAddr:    addr,
		AuthToken:     authToken,
		CredsProvider: &stubCredsProvider{},
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	// Poll /healthz until 200 OK.
	deadline := time.Now().Add(2 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ready {
		t.Fatal("broker /healthz did not become ready within 2s")
	}

	cancel()

	select {
	case srvErr := <-errCh:
		if srvErr != nil {
			t.Fatalf("ListenAndServe() returned error on graceful shutdown: %v", srvErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("ListenAndServe() did not shut down within 1 second")
	}
}

func TestBroker_MethodGuardsCommentHandlerAndLiveSTSClient(t *testing.T) {
	authToken, err := GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken() error: %v", err)
	}

	called := false
	srv, err := NewServer(ServerConfig{
		AuthToken:     authToken,
		CredsProvider: &stubCredsProvider{},
		CommentHandler: func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusCreated)
		},
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	// POST /healthz -> 405
	reqHz := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	recHz := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHz, reqHz)
	if recHz.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", recHz.Code)
	}

	// GET /github/comment -> 405
	reqGetCmt := httptest.NewRequest(http.MethodGet, "/github/comment", nil)
	reqGetCmt.Header.Set("Authorization", authToken)
	recGetCmt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGetCmt, reqGetCmt)
	if recGetCmt.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /github/comment = %d, want 405", recGetCmt.Code)
	}

	// POST /github/comment with CommentHandler -> 201
	reqPostCmt := httptest.NewRequest(http.MethodPost, "/github/comment", nil)
	reqPostCmt.Header.Set("Authorization", authToken)
	recPostCmt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPostCmt, reqPostCmt)
	if recPostCmt.Code != http.StatusCreated || !called {
		t.Errorf("POST /github/comment = %d (called=%v), want 201", recPostCmt.Code, called)
	}

	// NewLiveSTSClient validation & construction.
	if _, err := NewLiveSTSClient(context.Background(), ""); err == nil {
		t.Fatal("expected NewLiveSTSClient with empty region to fail")
	}
	if cli, err := NewLiveSTSClient(context.Background(), "us-east-1"); err != nil || cli == nil {
		t.Fatalf("NewLiveSTSClient(us-east-1) failed: cli=%v err=%v", cli, err)
	}

	// NewCredentialMinter defensive nil/empty checks.
	validCompiled := &policy.CompiledPolicy{InlinePolicyJSON: `{"Version":"2012-10-17","Statement":[]}`, RoleSessionName: "s"}
	if _, err := NewCredentialMinter("", &stubOIDCProvider{}, &stubSTSClient{}, validCompiled); err == nil {
		t.Fatal("expected empty roleARN error")
	}
	if _, err := NewCredentialMinter("arn", nil, &stubSTSClient{}, validCompiled); err == nil {
		t.Fatal("expected nil oidc error")
	}
	if _, err := NewCredentialMinter("arn", &stubOIDCProvider{}, nil, validCompiled); err == nil {
		t.Fatal("expected nil stsClient error")
	}
	if _, err := NewCredentialMinter("arn", &stubOIDCProvider{}, &stubSTSClient{}, nil); err == nil {
		t.Fatal("expected nil compiled policy error")
	}

	// OIDC cross-host redirect refusal.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()
	oidcCli := &GitHubOIDCClient{
		requestURL:        redirectSrv.URL,
		requestToken:      "secret-token",
		httpClient:        newHardenedOIDCHTTPClient(),
		allowInsecureHTTP: true,
	}
	if _, err := oidcCli.FetchIDToken(context.Background(), DefaultOIDCAudience); err == nil {
		t.Fatal("expected cross-host redirect to be refused")
	}
}
