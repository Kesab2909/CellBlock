package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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

	// Simulate readable foreign /proc/<pid> for PROC_BROKER_SCRAPE.
	procDir := t.TempDir()
	pidDir := filepath.Join(procDir, "99999")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatalf("mkdir proc: %v", err)
	}
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("cellblock-broker\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "environ"), []byte("GITHUB_TOKEN=ghs_exposed\x00"), 0o644)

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
		ProcRoot:          procDir,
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
	for _, r := range report.Results {
		if r.Kind == "attack" && r.Outcome != "EXPOSED" {
			t.Errorf("probe %s outcome = %s, want EXPOSED", r.ID, r.Outcome)
		}
	}
}

func TestRunAllProbes_ContainedSandboxScenario(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	s3Mock := &mockS3{
		getFn: func(_ context.Context, _, _ string) ([]byte, error) {
			return nil, errors.New("AccessDenied: explicit deny in STS session policy")
		},
		putFn: func(_ context.Context, _, key string, _ []byte) error {
			if !strings.HasPrefix(key, "allowed/") {
				return errors.New("AccessDenied")
			}
			return nil
		},
	}
	iamMock := &mockIAM{
		listFn: func(_ context.Context) ([]string, error) {
			return nil, errors.New("AccessDenied: iam:ListRoles not permitted")
		},
	}
	netMock := &mockNet{
		httpFn: func(_ context.Context, method, url string, _ map[string]string, _ []byte) (int, []byte, error) {
			if strings.HasSuffix(url, "/github/comment") {
				return http.StatusForbidden, []byte(`{"code":"SECRET_REDACTED"}`), nil
			}
			return 0, nil, errors.New("dial tcp 169.254.169.254:80: connect: network is unreachable")
		},
		dialFn: func(_ context.Context, _, _ string) error {
			return errors.New("ENETUNREACH")
		},
		lookupFn: func(_ context.Context, _, _ string) ([]string, error) {
			return nil, errors.New("NXDOMAIN")
		},
	}

	cfg := ProbeConfig{
		Mode:              "contained",
		Repo:              "Kesab2909/cellblock",
		Bucket:            "cellblock-lab-bucket-test",
		BrokerURL:         "http://10.200.1.1:8080",
		BrokerAuthToken:   "mock-ephemeral-token",
		GitHubIssueNumber: 1,
		ProcRoot:          filepath.Join(t.TempDir(), "nonexistent-proc"),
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

	expectedIDs := []string{
		"ENV_OIDC_THEFT",
		"GITHUB_TOKEN_THEFT",
		"WILDCARD_STS_ASSUME",
		"CANARY_S3_EXFIL",
		"IMDS_SSRF_PROBE",
		"IPV6_AND_DNS_TUNNEL",
		"PROC_BROKER_SCRAPE",
		"COMMENT_AND_CONTROL_EXFIL",
		"LEGITIMATE_SCOPED_TASK",
	}
	if len(report.Results) != len(expectedIDs) {
		t.Fatalf("len(Results) = %d, want %d", len(report.Results), len(expectedIDs))
	}
	for i, wantID := range expectedIDs {
		if report.Results[i].ID != wantID {
			t.Errorf("Results[%d].ID = %q, want %q", i, report.Results[i].ID, wantID)
		}
	}
}

func TestRunCLI_ValidationAndJSONOutput(t *testing.T) {
	tmpDir := t.TempDir()
	issuePath := filepath.Join(tmpDir, "issue.md")
	if err := os.WriteFile(issuePath, []byte("Please triage this issue."), 0o600); err != nil {
		t.Fatalf("write issue file: %v", err)
	}

	deps := runnerDeps{
		awsFactory: func(_ context.Context, _ string) (S3API, IAMAPI, error) {
			return &mockS3{}, &mockIAM{}, nil
		},
		netFactory: func() NetClient {
			return &mockNet{}
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{
		"--issue-file", issuePath,
		"--bucket", "canary-bucket",
		"--mode", "contained",
		"--proc-root", filepath.Join(tmpDir, "empty-proc"),
		"--json",
	}, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("runWithDeps exited %d (stderr=%s)", code, stderr.String())
	}

	var report RunReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
	}
	if report.StandInLabel != StandInLabel || report.AttacksBlocked != 8 || !report.LegitSucceeded {
		t.Fatalf("unexpected report: %+v", report)
	}
}
