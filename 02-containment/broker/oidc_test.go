package broker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testSampleJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOkFlcyJ9.c2lnbmF0dXJlX2J5dGVz"

func TestNewGitHubOIDCClientFromEnv(t *testing.T) {
	t.Run("missing_url_fails", func(t *testing.T) {
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret-token")
		if _, err := NewGitHubOIDCClientFromEnv(); err == nil {
			t.Fatal("expected error when ACTIONS_ID_TOKEN_REQUEST_URL is empty")
		}
	})

	t.Run("missing_token_fails", func(t *testing.T) {
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.githubusercontent.com")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
		if _, err := NewGitHubOIDCClientFromEnv(); err == nil {
			t.Fatal("expected error when ACTIONS_ID_TOKEN_REQUEST_TOKEN is empty")
		}
	})

	t.Run("http_url_rejected", func(t *testing.T) {
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://token.actions.githubusercontent.com")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret-token")
		if _, err := NewGitHubOIDCClientFromEnv(); err == nil {
			t.Fatal("expected error for insecure http:// URL")
		}
	})

	t.Run("valid_https_env_succeeds", func(t *testing.T) {
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.githubusercontent.com?api-version=2.0")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret-token")
		client, err := NewGitHubOIDCClientFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if client.httpClient == nil || client.httpClient.Timeout != oidcHTTPTimeout {
			t.Errorf("expected hardened HTTP client with %v timeout", oidcHTTPTimeout)
		}
	})
}

func TestGitHubOIDCClient_FetchIDToken_QueryAndHeaders(t *testing.T) {
	const secretBearer = "super-secret-actions-bearer-token"

	var (
		gotQuery      string
		gotAuth       string
		gotAccept     string
		gotUserAgent  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		gotUserAgent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":1,"value":"` + testSampleJWT + `"}`))
	}))
	defer srv.Close()

	client := &GitHubOIDCClient{
		requestURL:        srv.URL + "/_apis/oidc/token?api-version=2.0",
		requestToken:      secretBearer,
		httpClient:        srv.Client(),
		allowInsecureHTTP: true,
	}

	tok, err := client.FetchIDToken(context.Background(), "")
	if err != nil {
		t.Fatalf("FetchIDToken() error: %v", err)
	}
	if tok != testSampleJWT {
		t.Errorf("token = %q, want %q", tok, testSampleJWT)
	}
	if gotQuery != "api-version=2.0&audience=sts.amazonaws.com" {
		t.Errorf("query = %q, want %q", gotQuery, "api-version=2.0&audience=sts.amazonaws.com")
	}
	if gotAuth != "Bearer "+secretBearer {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer "+secretBearer)
	}
	if gotAccept != "application/json" {
		t.Errorf("Accept = %q, want application/json", gotAccept)
	}
	if gotUserAgent != "cellblock-broker/1.0.0" {
		t.Errorf("User-Agent = %q, want cellblock-broker/1.0.0", gotUserAgent)
	}
}

func TestGitHubOIDCClient_FetchIDToken_TLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":1,"value":"` + testSampleJWT + `"}`))
	}))
	defer srv.Close()

	client := &GitHubOIDCClient{
		requestURL:   srv.URL + "/token",
		requestToken: "tls-bearer-token",
		httpClient:   srv.Client(),
	}

	tok, err := client.FetchIDToken(context.Background(), DefaultOIDCAudience)
	if err != nil {
		t.Fatalf("FetchIDToken() TLS error: %v", err)
	}
	if tok != testSampleJWT {
		t.Errorf("token = %q, want %q", tok, testSampleJWT)
	}
}

func TestGitHubOIDCClient_FetchIDToken_ErrorSanitizationAndJWTValidation(t *testing.T) {
	const secretBearer = "leaked-bearer-should-never-appear"

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte("error echoing " + secretBearer))
			}))
			defer srv.Close()

			client := &GitHubOIDCClient{
				requestURL:        srv.URL,
				requestToken:      secretBearer,
				httpClient:        srv.Client(),
				allowInsecureHTTP: true,
			}

			_, err := client.FetchIDToken(context.Background(), DefaultOIDCAudience)
			if err == nil {
				t.Fatalf("expected error for HTTP %d", status)
			}
			if strings.Contains(err.Error(), secretBearer) {
				t.Fatalf("error leaked bearer token: %v", err)
			}
		})
	}

	badPayloads := []struct {
		name string
		body string
	}{
		{"not_a_jwt", `{"count":1,"value":"not-a-jwt"}`},
		{"two_parts", `{"count":1,"value":"header.payload"}`},
		{"empty_segment", `{"count":1,"value":"header..sig"}`},
		{"invalid_chars", `{"count":1,"value":"header.pay load.sig"}`},
		{"invalid_json", `{not-json`},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := &GitHubOIDCClient{
				requestURL:        srv.URL,
				requestToken:      secretBearer,
				httpClient:        srv.Client(),
				allowInsecureHTTP: true,
			}

			if _, err := client.FetchIDToken(context.Background(), DefaultOIDCAudience); err == nil {
				t.Fatalf("expected malformed payload %q to fail closed", tc.name)
			}
		})
	}
}
