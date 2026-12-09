package broker

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultListenAddr is the broker veth interface address inside the containment pair.
	DefaultListenAddr = "10.200.1.1:8080"

	// MinAuthTokenLen is the minimum permitted length for AWS_CONTAINER_AUTHORIZATION_TOKEN.
	MinAuthTokenLen = 16
)

// CredentialsProvider vends short-lived ECS container credentials.
type CredentialsProvider interface {
	GetCredentials(ctx context.Context) (*ECSCredentialsResponse, error)
}

// CommentHandlerFunc handles authenticated GitHub comment proxy requests.
type CommentHandlerFunc func(w http.ResponseWriter, r *http.Request)

// ServerConfig configures the hardened broker HTTP server.
type ServerConfig struct {
	ListenAddr     string
	AuthToken      string
	SessionName    string
	CredsProvider  CredentialsProvider
	CommentHandler CommentHandlerFunc
	AuditWriter    io.Writer
}

// Server serves scoped AWS STS credentials, readiness probes, and optional GitHub comment proxying.
type Server struct {
	cfg        ServerConfig
	httpServer *http.Server
	handler    http.Handler
	auditMu    sync.Mutex
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type auditRecord struct {
	Timestamp   string `json:"ts"`
	Event       string `json:"event"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	SessionName string `json:"session_name,omitempty"`
}

// GenerateAuthToken generates 32 cryptographically random bytes encoded as 64 hex characters.
func GenerateAuthToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate container authorization token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// NewServer validates ServerConfig and constructs a hardened HTTP server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.AuthToken) < MinAuthTokenLen {
		return nil, fmt.Errorf("AuthToken must be at least %d characters", MinAuthTokenLen)
	}
	if cfg.CredsProvider == nil {
		return nil, errors.New("CredsProvider must not be nil")
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.AuditWriter == nil {
		cfg.AuditWriter = io.Discard
	}

	s := &Server{cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/creds", s.requireAuth(s.handleCreds))
	mux.HandleFunc("/github/comment", s.requireAuth(s.handleComment))

	s.handler = s.recoverMiddleware(mux)
	s.httpServer = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	return s, nil
}

// Handler returns the middleware-wrapped HTTP handler for testing with httptest.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe binds the configured TCP address and serves until ctx is cancelled,
// performing a graceful shutdown with a 3-second timeout.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.ListenAddr, err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpServer.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.httpServer.Shutdown(shutdownCtx)
		srvErr := <-errCh
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			return srvErr
		}
		return nil
	case srvErr := <-errCh:
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			return srvErr
		}
		return nil
	}
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.writeAudit("PANIC_RECOVERED", r.RemoteAddr)
				writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	expected := []byte(s.cfg.AuthToken)
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractAuthToken(r.Header.Get("Authorization"))
		if len(token) == 0 || subtle.ConstantTimeCompare([]byte(token), expected) != 1 {
			s.writeAudit("AUTH_DENIED", r.RemoteAddr)
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid container authorization token")
			return
		}
		next(w, r)
	}
}

func extractAuthToken(header string) string {
	if strings.HasPrefix(header, "Bearer ") {
		return strings.TrimPrefix(header, "Bearer ")
	}
	return header
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (s *Server) handleCreds(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")

	creds, err := s.cfg.CredsProvider.GetCredentials(r.Context())
	if err != nil {
		s.writeAudit("STS_ERROR", r.RemoteAddr)
		writeJSONError(w, http.StatusBadGateway, "STS_ERROR", "failed to mint AWS credentials")
		return
	}

	s.writeAudit("CREDS_VENDED", r.RemoteAddr)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(creds)
}

func (s *Server) handleComment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	if s.cfg.CommentHandler == nil {
		writeJSONError(w, http.StatusForbidden, "COMMENT_DISABLED", "github comment proxy disabled")
		return
	}
	s.cfg.CommentHandler(w, r)
}

func (s *Server) writeAudit(event, remoteAddr string) {
	rec := auditRecord{
		Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
		Event:       event,
		RemoteAddr:  remoteAddr,
		SessionName: s.cfg.SessionName,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_, _ = s.cfg.AuditWriter.Write(append(line, '\n'))
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiError{
		Code:    code,
		Message: message,
	})
}
