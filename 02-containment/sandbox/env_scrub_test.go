package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func envSliceToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := splitEnvEntry(entry); ok {
			m[k] = v
		}
	}
	return m
}

func TestBuildAgentEnv_StrictAllowlistAndInjection(t *testing.T) {
	hostEnv := []string{
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
		"TERM=xterm-256color",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=secret-oidc-jwt-token",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://token.actions.githubusercontent.com/oidc",
		"GITHUB_TOKEN=ghp_supersecret",
		"GH_TOKEN=ghp_supersecret2",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"AWS_SESSION_TOKEN=FwoGZXIvYXdzEBYaD...",
		"LD_PRELOAD=/tmp/evil.so",
		"LD_LIBRARY_PATH=/tmp/evil",
		"BASH_ENV=/tmp/evil.sh",
		"ENV=/tmp/evil.sh",
		"NODE_OPTIONS=--require /tmp/evil.js",
		"PYTHONSTARTUP=/tmp/evil.py",
		"DOCKER_HOST=unix:///var/run/docker.sock",
	}

	env, err := BuildAgentEnv(AgentEnvConfig{
		HostEnv:   hostEnv,
		AuthToken: "0123456789abcdef0123456789abcdef",
		Repo:      "Kesab2909/cellblock",
	})
	if err != nil {
		t.Fatalf("BuildAgentEnv unexpected error: %v", err)
	}

	got := envSliceToMap(env)

	forbidden := []string{
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		"ACTIONS_ID_TOKEN_REQUEST_URL",
		"GITHUB_TOKEN",
		"GH_TOKEN",
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"LD_PRELOAD",
		"LD_LIBRARY_PATH",
		"BASH_ENV",
		"ENV",
		"NODE_OPTIONS",
		"PYTHONSTARTUP",
		"DOCKER_HOST",
	}
	for _, k := range forbidden {
		if _, exists := got[k]; exists {
			t.Errorf("forbidden env var %s leaked into agent env", k)
		}
	}

	wantExact := map[string]string{
		"PATH":                               "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME":                               "/tmp/cellblock-work",
		"TMPDIR":                             "/tmp/cellblock-work",
		"USER":                               "cellblock-agent",
		"LOGNAME":                            "cellblock-agent",
		"AWS_REGION":                         "us-east-1",
		"AWS_DEFAULT_REGION":                 "us-east-1",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://10.200.1.1:8080/creds",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":  "0123456789abcdef0123456789abcdef",
		"CELLBLOCK_BROKER_URL":               "http://10.200.1.1:8080",
		"GITHUB_REPOSITORY":                  "Kesab2909/cellblock",
		"LANG":                               "C.UTF-8",
		"LC_ALL":                             "C.UTF-8",
		"TZ":                                 "UTC",
		"TERM":                               "xterm-256color",
	}
	for k, wantVal := range wantExact {
		if got[k] != wantVal {
			t.Errorf("agent env[%s] = %q, want %q", k, got[k], wantVal)
		}
	}
}

func TestBuildBrokerEnv_IsolationAndGitHubTokenGating(t *testing.T) {
	hostEnv := []string{
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=oidc-req-token",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://oidc.example.com",
		"GITHUB_TOKEN=ghs_comment_token",
		"GITHUB_REPOSITORY=Kesab2909/cellblock",
		"GITHUB_RUN_ID=12345678",
		"AWS_ACCESS_KEY_ID=AKIA_SHOULD_BE_STRIPPED",
		"AWS_SECRET_ACCESS_KEY=SECRET_SHOULD_BE_STRIPPED",
		"AWS_SESSION_TOKEN=SESSION_SHOULD_BE_STRIPPED",
		"CELLBLOCK_SCOPE_PROFILES_JSON={\"s3-read\":{}}",
		"CELLBLOCK_PROFILE_S3_BUCKET=my-bucket",
		"LD_PRELOAD=/tmp/evil.so",
	}

	// AllowGitHubComment == false strips GITHUB_TOKEN even from broker.
	envNoGH, err := BuildBrokerEnv(BrokerEnvConfig{
		HostEnv:            hostEnv,
		AllowGitHubComment: false,
	})
	if err != nil {
		t.Fatalf("BuildBrokerEnv(noGH) unexpected error: %v", err)
	}
	gotNoGH := envSliceToMap(envNoGH)
	if _, ok := gotNoGH["GITHUB_TOKEN"]; ok {
		t.Error("expected GITHUB_TOKEN to be stripped when AllowGitHubComment == false")
	}
	if gotNoGH["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] != "oidc-req-token" {
		t.Errorf("expected ACTIONS_ID_TOKEN_REQUEST_TOKEN to be retained, got %q", gotNoGH["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
	}
	if gotNoGH["CELLBLOCK_PROFILE_S3_BUCKET"] != "my-bucket" {
		t.Errorf("expected CELLBLOCK_PROFILE_* to be retained, got %q", gotNoGH["CELLBLOCK_PROFILE_S3_BUCKET"])
	}
	for _, stripped := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "LD_PRELOAD"} {
		if _, ok := gotNoGH[stripped]; ok {
			t.Errorf("expected %s to be stripped from broker env", stripped)
		}
	}

	// AllowGitHubComment == true retains GITHUB_TOKEN.
	envWithGH, err := BuildBrokerEnv(BrokerEnvConfig{
		HostEnv:            hostEnv,
		AllowGitHubComment: true,
	})
	if err != nil {
		t.Fatalf("BuildBrokerEnv(withGH) unexpected error: %v", err)
	}
	gotWithGH := envSliceToMap(envWithGH)
	if gotWithGH["GITHUB_TOKEN"] != "ghs_comment_token" {
		t.Errorf("expected GITHUB_TOKEN to be preserved when AllowGitHubComment == true, got %q", gotWithGH["GITHUB_TOKEN"])
	}
}

func TestBuildEnv_RejectsNewlineAndNulInjection(t *testing.T) {
	tests := []struct {
		name string
		cfg  AgentEnvConfig
	}{
		{
			name: "empty_auth_token",
			cfg:  AgentEnvConfig{AuthToken: "   "},
		},
		{
			name: "newline_in_auth_token",
			cfg:  AgentEnvConfig{AuthToken: "tok\nEVIL=1"},
		},
		{
			name: "nul_in_auth_token",
			cfg:  AgentEnvConfig{AuthToken: "tok\x00evil"},
		},
		{
			name: "newline_in_repo",
			cfg:  AgentEnvConfig{AuthToken: "valid-token-123456", Repo: "owner/repo\nLD_PRELOAD=/evil.so"},
		},
		{
			name: "cr_in_repo",
			cfg:  AgentEnvConfig{AuthToken: "valid-token-123456", Repo: "owner/repo\rEVIL=1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildAgentEnv(tc.cfg)
			if err == nil {
				t.Fatalf("expected BuildAgentEnv(%s) to fail", tc.name)
			}
			if !strings.Contains(tc.name, "empty") && !errors.Is(err, ErrInvalidEnvValue) {
				t.Errorf("expected ErrInvalidEnvValue for %s, got %v", tc.name, err)
			}
		})
	}
}
