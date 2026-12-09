package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kesab2909/cellblock/02-containment/sandbox"
)

func TestLoopbackBridge_ForwardsTrafficAndCleanShutdown(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/creds" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"AccessKeyId":"ASIA_BRIDGE_OK"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveLoopbackBridge(ctx, "127.0.0.1:0", targetAddr, readyCh)
	}()

	listenAddr := <-readyCh
	resp, err := http.Get("http://" + listenAddr + "/creds")
	if err != nil {
		t.Fatalf("GET via loopback bridge failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ASIA_BRIDGE_OK") {
		t.Fatalf("unexpected response via bridge: status=%d body=%s", resp.StatusCode, string(body))
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serveLoopbackBridge returned error on cancel: %v", err)
	}
}

func TestLoopbackBridge_AgentEnvAlwaysUsesLoopback(t *testing.T) {
	agentURL, stop, err := startNetnsLoopbackBridge(context.Background(), "cb-test", "10.200.1.1:8080", true)
	if err != nil {
		t.Fatalf("startNetnsLoopbackBridge: %v", err)
	}
	defer stop()

	if agentURL != "http://127.0.0.1:8080" {
		t.Fatalf("agentURL = %q, want http://127.0.0.1:8080", agentURL)
	}

	env, err := sandbox.BuildAgentEnv(sandbox.AgentEnvConfig{
		BrokerBaseURL: agentURL,
		AuthToken:     "0123456789abcdef0123456789abcdef",
		Repo:          "Kesab2909/cellblock",
	})
	if err != nil {
		t.Fatalf("BuildAgentEnv: %v", err)
	}

	var foundCredsURI string
	for _, entry := range env {
		if strings.HasPrefix(entry, "AWS_CONTAINER_CREDENTIALS_FULL_URI=") {
			foundCredsURI = strings.TrimPrefix(entry, "AWS_CONTAINER_CREDENTIALS_FULL_URI=")
		}
	}
	if !strings.HasPrefix(foundCredsURI, "http://127.0.0.1:") || strings.Contains(foundCredsURI, "10.200.1.1") {
		t.Fatalf("AWS_CONTAINER_CREDENTIALS_FULL_URI must use 127.0.0.1 (never 10.200.1.1), got %q", foundCredsURI)
	}
}

func TestLoopbackBridge_CLIFlagValidation(t *testing.T) {
	var errBuf bytes.Buffer
	if code := runLoopbackBridge([]string{"--listen", "127.0.0.1:0"}, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for missing --target, got %d", code)
	}
	if code := runLoopbackBridge([]string{"--unknown"}, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown flag, got %d", code)
	}
}
