package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// DefaultOIDCAudience is the standard AWS STS audience for GitHub Actions OIDC tokens.
	DefaultOIDCAudience = "sts.amazonaws.com"

	maxOIDCResponseBytes = 64 * 1024
	oidcHTTPTimeout      = 10 * time.Second
)

// OIDCTokenProvider fetches short-lived OIDC ID tokens for a target audience.
type OIDCTokenProvider interface {
	FetchIDToken(ctx context.Context, audience string) (string, error)
}

// GitHubOIDCClient fetches OIDC JWTs from GitHub Actions' token request endpoint.
type GitHubOIDCClient struct {
	requestURL        string
	requestToken      string
	httpClient        *http.Client
	allowInsecureHTTP bool
}

// NewGitHubOIDCClientFromEnv constructs a GitHubOIDCClient from
// ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN,
// enforcing HTTPS and a hardened HTTP client configuration.
func NewGitHubOIDCClientFromEnv() (*GitHubOIDCClient, error) {
	reqURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	if reqURL == "" {
		return nil, errors.New("ACTIONS_ID_TOKEN_REQUEST_URL is not set")
	}
	reqToken := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	if reqToken == "" {
		return nil, errors.New("ACTIONS_ID_TOKEN_REQUEST_TOKEN is not set")
	}

	parsed, err := url.Parse(reqURL)
	if err != nil {
		return nil, fmt.Errorf("parse ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return nil, errors.New("ACTIONS_ID_TOKEN_REQUEST_URL must be a valid https:// URL")
	}

	return &GitHubOIDCClient{
		requestURL:   reqURL,
		requestToken: reqToken,
		httpClient:   newHardenedOIDCHTTPClient(),
	}, nil
}

func newHardenedOIDCHTTPClient() *http.Client {
	return &http.Client{
		Timeout: oidcHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Host, orig.Host) || !strings.EqualFold(req.URL.Scheme, orig.Scheme) {
				return errors.New("refusing cross-host or scheme-changing redirect from OIDC endpoint")
			}
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			return nil
		},
	}
}

// FetchIDToken requests an OIDC JWT for the specified audience (defaulting to DefaultOIDCAudience).
// It never includes the request bearer token or returned JWT in error messages.
func (c *GitHubOIDCClient) FetchIDToken(ctx context.Context, audience string) (string, error) {
	if c == nil {
		return "", errors.New("oidc client is nil")
	}
	if strings.TrimSpace(c.requestURL) == "" || strings.TrimSpace(c.requestToken) == "" {
		return "", errors.New("oidc client missing request URL or token")
	}

	if strings.TrimSpace(audience) == "" {
		audience = DefaultOIDCAudience
	}

	parsed, err := url.Parse(c.requestURL)
	if err != nil {
		return "", fmt.Errorf("parse oidc request URL: %w", err)
	}
	if parsed.Host == "" {
		return "", errors.New("oidc request URL missing host")
	}
	if !c.allowInsecureHTTP && !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("oidc request URL must use https://")
	}
	if !strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http") {
		return "", errors.New("oidc request URL must use http or https scheme")
	}

	q := parsed.Query()
	q.Set("audience", audience)
	parsed.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build oidc request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.requestToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cellblock-broker/1.0.0")

	client := c.httpClient
	if client == nil {
		client = newHardenedOIDCHTTPClient()
	}

	resp, err := client.Do(req)
	if err != nil {
		// Avoid surfacing url.Error details that could contain sensitive query/header state.
		return "", errors.New("oidc token request failed")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCResponseBytes))
	if err != nil {
		return "", errors.New("read oidc token response failed")
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("oidc token endpoint returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Count int    `json:"count"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", errors.New("decode oidc token response: invalid JSON")
	}

	if !isValidJWTStructure(payload.Value) {
		return "", errors.New("oidc token response contained malformed JWT")
	}

	return payload.Value, nil
}

func isValidJWTStructure(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 {
			return false
		}
		for i := 0; i < len(p); i++ {
			b := p[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_') {
				return false
			}
		}
	}
	return true
}
