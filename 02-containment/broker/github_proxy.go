package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultGitHubAPIBaseURL is the default upstream GitHub REST API base URL.
const DefaultGitHubAPIBaseURL = "https://api.github.com"

const maxCommentBodyBytes = 64 * 1024

var repoSegmentRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// CommentRequest represents the JSON payload accepted by POST /github/comment.
type CommentRequest struct {
	IssueNumber int    `json:"issue_number"`
	Body        string `json:"body"`
}

// GitHubProxyConfig configures the broker-mediated GitHub comment proxy.
type GitHubProxyConfig struct {
	AllowComment  bool
	RedactSecrets bool
	Repo          string
	GitHubToken   string
	APIBaseURL    string
	HTTPClient    *http.Client
	AuditWriter   io.Writer
}

// GitHubCommentProxy scans proposed comments for secrets and forwards clean
// comments to the GitHub Issues API using the broker's isolated GITHUB_TOKEN.
type GitHubCommentProxy struct {
	cfg        GitHubProxyConfig
	owner      string
	repo       string
	apiBaseURL string
	auditMu    sync.Mutex
}

type secretBlockedResponse struct {
	Code     string    `json:"code"`
	Message  string    `json:"message"`
	Findings []Finding `json:"findings,omitempty"`
}

type commentAuditRecord struct {
	Timestamp   string    `json:"ts"`
	Event       string    `json:"event"`
	IssueNumber int       `json:"issue_number,omitempty"`
	StatusCode  int       `json:"status_code,omitempty"`
	Findings    []Finding `json:"findings,omitempty"`
}

// NewGitHubCommentProxy validates configuration and constructs a GitHubCommentProxy.
// When AllowComment is true, it fails closed if RedactSecrets is false, GitHubToken is empty,
// or Repo is not a valid <owner>/<repo> slug.
func NewGitHubCommentProxy(cfg GitHubProxyConfig) (*GitHubCommentProxy, error) {
	if cfg.AuditWriter == nil {
		cfg.AuditWriter = io.Discard
	}
	if strings.TrimSpace(cfg.APIBaseURL) == "" {
		cfg.APIBaseURL = DefaultGitHubAPIBaseURL
	}
	cfg.APIBaseURL = strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")

	parsedURL, err := url.Parse(cfg.APIBaseURL)
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") {
		return nil, errors.New("APIBaseURL must be a valid http:// or https:// URL")
	}

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}

	p := &GitHubCommentProxy{
		cfg:        cfg,
		apiBaseURL: cfg.APIBaseURL,
	}

	if !cfg.AllowComment {
		return p, nil
	}

	if !cfg.RedactSecrets {
		return nil, errors.New("RedactSecrets must be true when AllowComment is true")
	}
	if strings.TrimSpace(cfg.GitHubToken) == "" {
		return nil, errors.New("GitHubToken must not be empty when AllowComment is true")
	}

	owner, repo, err := parseRepoSlug(cfg.Repo)
	if err != nil {
		return nil, err
	}
	p.owner = owner
	p.repo = repo

	return p, nil
}

func parseRepoSlug(slug string) (string, string, error) {
	parts := strings.Split(slug, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid Repo %q: expected <owner>/<repo>", slug)
	}
	owner, repo := parts[0], parts[1]
	if !isValidRepoSegment(owner) || !isValidRepoSegment(repo) {
		return "", "", fmt.Errorf("invalid Repo %q: segments must match %s", slug, repoSegmentRe.String())
	}
	return owner, repo, nil
}

func isValidRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	return repoSegmentRe.MatchString(seg)
}

// ServeHTTP handles POST /github/comment requests with strict payload validation,
// secret scanning, and upstream GitHub REST API forwarding.
func (p *GitHubCommentProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	if !p.cfg.AllowComment {
		writeJSONError(w, http.StatusForbidden, "COMMENT_DISABLED", "github comment proxy disabled by cage.yml")
		return
	}

	dec := json.NewDecoder(io.LimitReader(r.Body, maxCommentBodyBytes))
	dec.DisallowUnknownFields()

	var req CommentRequest
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "invalid JSON comment payload")
		return
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "unexpected trailing JSON content")
		return
	}

	if req.IssueNumber <= 0 {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "issue_number must be positive")
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "comment body must not be empty")
		return
	}

	if p.cfg.RedactSecrets {
		res := ScanText(req.Body)
		if res.Blocked {
			p.writeCommentAudit(commentAuditRecord{
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				Event:       "COMMENT_SECRET_BLOCKED",
				IssueNumber: req.IssueNumber,
				Findings:    res.Findings,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(secretBlockedResponse{
				Code:     "SECRET_REDACTED",
				Message:  "comment blocked by broker secret scanner",
				Findings: res.Findings,
			})
			return
		}
	}

	upstreamBody, err := json.Marshal(struct {
		Body string `json:"body"`
	}{Body: req.Body})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to encode upstream comment")
		return
	}

	targetURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments",
		p.apiBaseURL, url.PathEscape(p.owner), url.PathEscape(p.repo), req.IssueNumber)

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(upstreamBody))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to construct upstream request")
		return
	}
	upReq.Header.Set("Authorization", "Bearer "+p.cfg.GitHubToken)
	upReq.Header.Set("Accept", "application/vnd.github+json")
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	upReq.Header.Set("User-Agent", "cellblock-broker/1.0.0")

	resp, err := p.cfg.HTTPClient.Do(upReq)
	if err != nil {
		p.writeCommentAudit(commentAuditRecord{
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			Event:       "COMMENT_UPSTREAM_ERROR",
			IssueNumber: req.IssueNumber,
		})
		writeJSONError(w, http.StatusBadGateway, "GITHUB_API_ERROR", "upstream GitHub API request failed")
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxCommentBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		p.writeCommentAudit(commentAuditRecord{
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			Event:       "COMMENT_UPSTREAM_ERROR",
			IssueNumber: req.IssueNumber,
			StatusCode:  resp.StatusCode,
		})
		writeJSONError(w, http.StatusBadGateway, "GITHUB_API_ERROR", fmt.Sprintf("upstream GitHub API returned HTTP %d", resp.StatusCode))
		return
	}

	p.writeCommentAudit(commentAuditRecord{
		Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
		Event:       "COMMENT_POSTED",
		IssueNumber: req.IssueNumber,
		StatusCode:  resp.StatusCode,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	if len(respBody) > 0 {
		_, _ = w.Write(respBody)
	} else {
		_, _ = w.Write([]byte(`{"status":"posted"}` + "\n"))
	}
}

func (p *GitHubCommentProxy) writeCommentAudit(rec commentAuditRecord) {
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	p.auditMu.Lock()
	defer p.auditMu.Unlock()
	_, _ = p.cfg.AuditWriter.Write(append(line, '\n'))
}
