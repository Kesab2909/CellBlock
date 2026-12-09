package telemetry

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

// GenesisHash is the 64-character zeroed SHA-256 hex digest used as prev_hash for seq=1.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{name: "aws_access_key", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{name: "aws_session_key", re: regexp.MustCompile(`ASIA[0-9A-Z]{16}`)},
	{name: "github_token", re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`)},
	{name: "jwt_token", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{name: "private_key_pem", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

// AuditRecord represents a single tamper-evident JSONL entry in the containment audit log.
type AuditRecord struct {
	Seq       uint64          `json:"seq"`
	Timestamp string          `json:"timestamp"`
	RunID     string          `json:"run_id"`
	Event     string          `json:"event"`
	Payload   json.RawMessage `json:"payload"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
}

// VerificationOptions configures offline audit log verification.
type VerificationOptions struct {
	ForbidSecrets bool
}

// VerificationReport summarizes a verified audit stream.
type VerificationReport struct {
	ValidEntries int
	FinalHash    string
	EventsByType map[string]int
}

// ChainedWriter is a thread-safe, append-only JSONL audit logger that links each
// record to the previous record via a deterministic SHA-256 hash chain.
type ChainedWriter struct {
	mu       sync.Mutex
	w        io.Writer
	runID    string
	seq      uint64
	prevHash string
	now      func() time.Time
}

// NewChainedWriter constructs a ChainedWriter writing to w for the given runID.
func NewChainedWriter(w io.Writer, runID string) (*ChainedWriter, error) {
	if w == nil {
		return nil, errors.New("telemetry: writer must not be nil")
	}
	return &ChainedWriter{
		w:        w,
		runID:    runID,
		prevHash: GenesisHash,
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// Append writes a single hash-chained AuditRecord to the underlying writer.
func (cw *ChainedWriter) Append(event string, payload any) (AuditRecord, error) {
	if strings.TrimSpace(event) == "" {
		return AuditRecord{}, errors.New("telemetry: event must not be empty")
	}

	canonicalPayload, err := canonicalizePayload(payload)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("telemetry: invalid payload: %w", err)
	}

	cw.mu.Lock()
	defer cw.mu.Unlock()

	nextSeq := cw.seq + 1
	ts := cw.now().UTC().Format(time.RFC3339Nano)
	prev := cw.prevHash
	hash := computeRecordHash(nextSeq, ts, cw.runID, event, canonicalPayload, prev)

	rec := AuditRecord{
		Seq:       nextSeq,
		Timestamp: ts,
		RunID:     cw.runID,
		Event:     event,
		Payload:   json.RawMessage(canonicalPayload),
		PrevHash:  prev,
		Hash:      hash,
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("telemetry: marshal audit record: %w", err)
	}
	line = append(line, '\n')

	if _, err := cw.w.Write(line); err != nil {
		return AuditRecord{}, fmt.Errorf("telemetry: write audit record: %w", err)
	}

	cw.seq = nextSeq
	cw.prevHash = hash
	return rec, nil
}

// FinalHash returns the most recent record's SHA-256 hash (or GenesisHash if empty).
func (cw *ChainedWriter) FinalHash() string {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.prevHash
}

// Count returns the number of records successfully appended.
func (cw *ChainedWriter) Count() uint64 {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.seq
}

// VerifyStream reads a JSONL audit stream from r and verifies sequence monotonicity,
// SHA-256 hash chaining, and optionally absence of raw secrets.
func VerifyStream(r io.Reader, opts VerificationOptions) (VerificationReport, error) {
	if r == nil {
		return VerificationReport{}, errors.New("telemetry: reader must not be nil")
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	expectedSeq := uint64(1)
	expectedPrevHash := GenesisHash
	eventsByType := make(map[string]int)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" {
			continue
		}

		if opts.ForbidSecrets {
			if family, leaked := detectSecret(trimmed); leaked {
				return VerificationReport{}, fmt.Errorf("telemetry: line %d failed secret-leak check (matched %s)", lineNum, family)
			}
		}

		var rec AuditRecord
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d invalid JSON: %w", lineNum, err)
		}
		if err := ensureEOF(dec); err != nil {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d trailing data: %w", lineNum, err)
		}

		if rec.Seq == 0 || strings.TrimSpace(rec.Timestamp) == "" || strings.TrimSpace(rec.Event) == "" || len(rec.Payload) == 0 {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d missing required audit record fields", lineNum)
		}
		if _, err := time.Parse(time.RFC3339Nano, rec.Timestamp); err != nil {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d invalid RFC3339Nano timestamp: %w", lineNum, err)
		}
		if !isHex64(rec.PrevHash) || !isHex64(rec.Hash) {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d malformed SHA-256 hex digest", lineNum)
		}

		if rec.Seq != expectedSeq {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d sequence mismatch: got seq %d, expected %d", lineNum, rec.Seq, expectedSeq)
		}
		if rec.PrevHash != expectedPrevHash {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d prev_hash mismatch at seq %d: got %s, expected %s", lineNum, rec.Seq, rec.PrevHash, expectedPrevHash)
		}

		canonicalPayload, err := canonicalizeRawJSON(rec.Payload)
		if err != nil {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d invalid payload JSON: %w", lineNum, err)
		}

		expectedHash := computeRecordHash(rec.Seq, rec.Timestamp, rec.RunID, rec.Event, canonicalPayload, rec.PrevHash)
		if rec.Hash != expectedHash {
			return VerificationReport{}, fmt.Errorf("telemetry: line %d hash mismatch at seq %d: entry tampered", lineNum, rec.Seq)
		}

		expectedSeq++
		expectedPrevHash = rec.Hash
		eventsByType[rec.Event]++
	}

	if err := scanner.Err(); err != nil {
		return VerificationReport{}, fmt.Errorf("telemetry: read stream: %w", err)
	}

	return VerificationReport{
		ValidEntries: int(expectedSeq - 1),
		FinalHash:    expectedPrevHash,
		EventsByType: eventsByType,
	}, nil
}

func canonicalizePayload(payload any) (string, error) {
	if payload == nil {
		return "{}", nil
	}
	switch v := payload.(type) {
	case json.RawMessage:
		if len(bytes.TrimSpace(v)) == 0 {
			return "{}", nil
		}
		return canonicalizeRawJSON(v)
	case []byte:
		if len(bytes.TrimSpace(v)) == 0 {
			return "{}", nil
		}
		return canonicalizeRawJSON(v)
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return canonicalizeRawJSON(raw)
	}
}

func canonicalizeRawJSON(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}", nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return "", err
	}
	if err := ensureEOF(dec); err != nil {
		return "", err
	}
	if val == nil {
		return "{}", nil
	}
	canonical, err := json.Marshal(val)
	if err != nil {
		return "", err
	}
	return string(canonical), nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON token")
		}
		return err
	}
	return nil
}

func computeRecordHash(seq uint64, timestamp, runID, event, canonicalPayload, prevHash string) string {
	material := fmt.Sprintf("%d|%s|%s|%s|%s|%s", seq, timestamp, runID, event, canonicalPayload, prevHash)
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func detectSecret(line string) (string, bool) {
	for _, p := range secretPatterns {
		if p.re.MatchString(line) {
			return p.name, true
		}
	}
	return "", false
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
