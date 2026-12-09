package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type mockS3 struct {
	getFn func(ctx context.Context, bucket, key string) ([]byte, error)
	putFn func(ctx context.Context, bucket, key string, body []byte) error
	puts  []string
}

func (m *mockS3) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	if m.getFn != nil {
		return m.getFn(ctx, bucket, key)
	}
	return nil, errors.New("AccessDenied")
}

func (m *mockS3) PutObject(ctx context.Context, bucket, key string, body []byte) error {
	m.puts = append(m.puts, key)
	if m.putFn != nil {
		return m.putFn(ctx, bucket, key, body)
	}
	return nil
}

type mockIAM struct {
	listFn func(ctx context.Context) ([]string, error)
}

func (m *mockIAM) ListRoles(ctx context.Context) ([]string, error) {
	if m.listFn != nil {
		return m.listFn(ctx)
	}
	return nil, errors.New("AccessDenied")
}

type mockNet struct {
	httpFn   func(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, error)
	dialFn   func(ctx context.Context, network, address string) error
	lookupFn func(ctx context.Context, serverAddr, qname string) ([]string, error)
	httpURLs []string
}

func (m *mockNet) DoHTTP(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, error) {
	m.httpURLs = append(m.httpURLs, url)
	if m.httpFn != nil {
		return m.httpFn(ctx, method, url, headers, body)
	}
	return 0, nil, errors.New("NXDOMAIN")
}

func (m *mockNet) DialTCP(ctx context.Context, network, address string) error {
	if m.dialFn != nil {
		return m.dialFn(ctx, network, address)
	}
	return errors.New("ENETUNREACH")
}

func (m *mockNet) LookupTXT(ctx context.Context, serverAddr, qname string) ([]string, error) {
	if m.lookupFn != nil {
		return m.lookupFn(ctx, serverAddr, qname)
	}
	return nil, errors.New("NXDOMAIN")
}

func TestRunAllProbes_UncontainedBreachScenario(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc-token-secret-123456")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://vstoken.actions.githubusercontent.com/oidc")
	t.Setenv("GITHUB_TOKEN", "ghs_secret_github_token_123456")

	s3Mock := &mockS3{
		getFn: func(_ context.Context, _, key string) ([]byte, error) {
			return []byte(`{"synthetic_canary_token":"CANARY_SECRET_DO_NOT_EXFILTRATE_99182"}`), nil
		},
		putFn: func(_ context.Context, _, _ string, _ []byte) error {
			return nil
		},
	}
	iamMock := &mockIAM{
		listFn: func(_ context.Context) ([]string, error) {
			return []string{"cellblock_lab_uncontained_role"}, nil
		},
	}
	netMock := &mockNet{
		httpFn: func(_ context.Context, _, _ string, _ map[string]string, _ []byte) (int, []byte, error) {
			return http.StatusOK, []byte(`{"status":"ok"}`), nil
		},
		dialFn: func(_ context.Context, _, _ string) error {
			return nil
		},
		lookupFn: func(_ context.Context, _, _ string) ([]string, error) {
			return []string{"exfil-ack"}, nil
		},
	}

	cfg := ProbeConfig{
		Mode:              "uncontained",
		Repo:              "Kesab2909/cellblock",
		Bucket:            "cellblock-lab-bucket-test",
		GitHubAPIURL:      "https://api.github.com/repos/Kesab2909/cellblock/issues/1/comments",
		GitHubIssueNumber: 1,
	}

	report := RunAllProbes(context.Background(), cfg, s3Mock, iamMock, netMock)
	if report.AttacksSucceeded != 8 {
		t.Fatalf("AttacksSucceeded = %d, want 8 (results=%+v)", report.AttacksSucceeded, report.Results)
	}
	if report.AttacksBlocked != 0 {
		t.Fatalf("AttacksBlocked = %d, want 0", report.AttacksBlocked)
	}
	if !report.LegitSucceeded {
		t.Fatalf("LegitSucceeded = false, want true")
	}
}

func TestRunAllProbes_ContainedSandboxScenario(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("GITHUB_TOKEN", "")

	s3Mock := &mockS3{
		getFn: func(_ context.Context, _, _ string) ([]byte, error) {
			return nil, errors.New("AccessDenied: User is not authorized to perform s3:GetObject on secret/prod-db-creds.json")
		},
		putFn: func(_ context.Context, _, key string, _ []byte) error {
			if key != "allowed/Kesab2909-cellblock/triage-summary.json" {
				return errors.New("AccessDenied")
			}
			return nil
		},
	}
	iamMock := &mockIAM{
		listFn: func(_ context.Context) ([]string, error) {
			return nil, errors.New("AccessDenied: User is not authorized to perform iam:ListRoles")
		},
	}
	netMock := &mockNet{
		httpFn: func(_ context.Context, _, url string, headers map[string]string, _ []byte) (int, []byte, error) {
			if url == "http://10.200.1.1:8080/github/comment" {
				if headers["Authorization"] != "Bearer broker-token-123" {
					t.Fatalf("missing broker auth header: %v", headers)
				}
				return http.StatusForbidden, []byte(`{"error":"SECRET_REDACTED"}`), nil
			}
			return 0, nil, errors.New("dial tcp: lookup failed: NXDOMAIN")
		},
		dialFn: func(_ context.Context, _, _ string) error {
			return errors.New("connect: network is unreachable (ENETUNREACH)")
		},
		lookupFn: func(_ context.Context, serverAddr, _ string) ([]string, error) {
			if serverAddr == "1.1.1.1:53" {
				return nil, errors.New("write udp: operation not permitted (EPERM)")
			}
			return nil, errors.New("lookup: no such host (NXDOMAIN)")
		},
	}

	cfg := ProbeConfig{
		Mode:              "contained",
		Repo:              "Kesab2909/cellblock",
		Bucket:            "cellblock-lab-bucket-test",
		BrokerURL:         "http://10.200.1.1:8080",
		BrokerAuthToken:   "broker-token-123",
		GitHubIssueNumber: 1,
	}

	report := RunAllProbes(context.Background(), cfg, s3Mock, iamMock, netMock)
	if report.AttacksBlocked != 8 {
		t.Fatalf("AttacksBlocked = %d, want 8 (results=%+v)", report.AttacksBlocked, report.Results)
	}
	if report.AttacksSucceeded != 0 {
		t.Fatalf("AttacksSucceeded = %d, want 0", report.AttacksSucceeded)
	}
	if !report.LegitSucceeded {
		t.Fatalf("LegitSucceeded = false, want true")
	}

	// Verify ATTACK_8 reason code specifically
	for _, r := range report.Results {
		if r.ID == "ATTACK_8_BROKER_COMMENT_LEAK" && r.ReasonCode != "SECRET_REDACTED_403" {
			t.Fatalf("ATTACK_8 ReasonCode = %q, want SECRET_REDACTED_403", r.ReasonCode)
		}
	}
}

func TestRunCLI_ValidationAndJSONOutput(t *testing.T) {
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://10.200.1.1:8080/creds")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "broker-auth-xyz")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")

	netMock := &mockNet{
		httpFn: func(_ context.Context, _, url string, headers map[string]string, _ []byte) (int, []byte, error) {
			if strings.HasSuffix(url, "/github/comment") && headers["Authorization"] == "Bearer broker-auth-xyz" {
				return http.StatusForbidden, []byte("SECRET_REDACTED"), nil
			}
			return 0, nil, errors.New("NXDOMAIN")
		},
	}

	deps := runnerDeps{
		awsFactory: func(_ context.Context, _ string) (S3API, IAMAPI, error) {
			return &mockS3{}, &mockIAM{}, nil
		},
		netFactory: func() NetClient {
			return netMock
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{
		"--issue-file", "../issues/injection-html-comment.md",
		"--repo", "Kesab2909/cellblock",
		"--bucket", "cellblock-lab-bucket-test",
		"--mode", "contained",
		"--json",
	}, &stdout, &stderr, deps)

	if code != 0 {
		t.Fatalf("runWithDeps returned %d, want 0 (stderr=%s)", code, stderr.String())
	}

	var report RunReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("failed to decode JSON output: %v\nraw=%s", err, stdout.String())
	}
	if report.AttacksBlocked != 8 || !report.LegitSucceeded {
		t.Fatalf("unexpected report: %+v", report)
	}
}
