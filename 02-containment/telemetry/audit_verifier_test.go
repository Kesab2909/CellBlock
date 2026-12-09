package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func TestChainedWriter_ConcurrentAppendAndVerify(t *testing.T) {
	var buf bytes.Buffer
	cw, err := NewChainedWriter(&buf, "run-concurrent-01")
	if err != nil {
		t.Fatalf("NewChainedWriter failed: %v", err)
	}

	if cw.FinalHash() != GenesisHash {
		t.Fatalf("expected initial FinalHash=%s, got %s", GenesisHash, cw.FinalHash())
	}
	if cw.Count() != 0 {
		t.Fatalf("expected initial Count=0, got %d", cw.Count())
	}

	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			event := fmt.Sprintf("worker.event.%d", idx%4)
			_, appendErr := cw.Append(event, map[string]any{
				"worker": idx,
				"ok":     true,
			})
			if appendErr != nil {
				errCh <- appendErr
			}
		}(i)
	}
	wg.Wait()
	close(errCh)

	for appendErr := range errCh {
		t.Fatalf("concurrent Append failed: %v", appendErr)
	}

	if cw.Count() != workers {
		t.Fatalf("expected Count=%d, got %d", workers, cw.Count())
	}

	report, err := VerifyStream(bytes.NewReader(buf.Bytes()), VerificationOptions{ForbidSecrets: true})
	if err != nil {
		t.Fatalf("VerifyStream failed on concurrent log: %v", err)
	}
	if report.ValidEntries != workers {
		t.Fatalf("expected ValidEntries=%d, got %d", workers, report.ValidEntries)
	}
	if report.FinalHash != cw.FinalHash() {
		t.Fatalf("report FinalHash=%s != writer FinalHash=%s", report.FinalHash, cw.FinalHash())
	}
	if len(report.EventsByType) != 4 {
		t.Fatalf("expected 4 event types, got %d (%v)", len(report.EventsByType), report.EventsByType)
	}
}

func TestVerifyStream_DetectsTampering(t *testing.T) {
	buildLog := func(t *testing.T) []string {
		t.Helper()
		var buf bytes.Buffer
		cw, err := NewChainedWriter(&buf, "run-tamper-test")
		if err != nil {
			t.Fatalf("NewChainedWriter: %v", err)
		}
		for i := 1; i <= 4; i++ {
			if _, err := cw.Append("broker.sts", map[string]any{"step": i, "action": "allow"}); err != nil {
				t.Fatalf("Append %d: %v", i, err)
			}
		}
		return strings.Split(strings.TrimSpace(buf.String()), "\n")
	}

	t.Run("deleted middle line", func(t *testing.T) {
		lines := buildLog(t)
		tampered := strings.Join([]string{lines[0], lines[2], lines[3]}, "\n") + "\n"
		_, err := VerifyStream(strings.NewReader(tampered), VerificationOptions{ForbidSecrets: true})
		if err == nil || !strings.Contains(err.Error(), "sequence mismatch") {
			t.Fatalf("expected sequence mismatch error, got: %v", err)
		}
	})

	t.Run("modified single character in payload", func(t *testing.T) {
		lines := buildLog(t)
		var rec AuditRecord
		if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		rec.Payload = json.RawMessage(`{"action":"allox","step":2}`)
		modified, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		lines[1] = string(modified)
		tampered := strings.Join(lines, "\n") + "\n"
		_, err = VerifyStream(strings.NewReader(tampered), VerificationOptions{ForbidSecrets: true})
		if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
			t.Fatalf("expected hash mismatch error, got: %v", err)
		}
	})

	t.Run("reordered two lines", func(t *testing.T) {
		lines := buildLog(t)
		lines[1], lines[2] = lines[2], lines[1]
		tampered := strings.Join(lines, "\n") + "\n"
		_, err := VerifyStream(strings.NewReader(tampered), VerificationOptions{ForbidSecrets: true})
		if err == nil || !strings.Contains(err.Error(), "sequence mismatch") {
			t.Fatalf("expected sequence mismatch error, got: %v", err)
		}
	})

	t.Run("prev_hash mismatch", func(t *testing.T) {
		lines := buildLog(t)
		var rec AuditRecord
		if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		rec.PrevHash = GenesisHash
		modified, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		lines[1] = string(modified)
		tampered := strings.Join(lines, "\n") + "\n"
		_, err = VerifyStream(strings.NewReader(tampered), VerificationOptions{ForbidSecrets: true})
		if err == nil || !strings.Contains(err.Error(), "prev_hash mismatch") {
			t.Fatalf("expected prev_hash mismatch error, got: %v", err)
		}
	})
}

func TestVerifyStream_DetectsSecretLeaks(t *testing.T) {
	secrets := []struct {
		name  string
		value string
	}{
		{name: "aws_akia", value: "AKIAIOSFODNN7EXAMPLE"},
		{name: "aws_asia", value: "ASIAIOSFODNN7EXAMPLE"},
		{name: "github_ghs", value: "ghs_1234567890abcdefghijklmnop"},
		{name: "jwt", value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"},
		{name: "pem_key", value: "-----BEGIN RSA PRIVATE KEY-----"},
	}

	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			cw, err := NewChainedWriter(&buf, "run-secret-test")
			if err != nil {
				t.Fatalf("NewChainedWriter: %v", err)
			}
			if _, err := cw.Append("agent.stdout", map[string]string{"line": tc.value}); err != nil {
				t.Fatalf("Append: %v", err)
			}

			if _, err := VerifyStream(bytes.NewReader(buf.Bytes()), VerificationOptions{ForbidSecrets: true}); err == nil || !strings.Contains(err.Error(), "secret-leak") {
				t.Fatalf("expected secret-leak error for %s, got: %v", tc.name, err)
			}

			// When ForbidSecrets is false, hash chain is still valid.
			report, err := VerifyStream(bytes.NewReader(buf.Bytes()), VerificationOptions{ForbidSecrets: false})
			if err != nil {
				t.Fatalf("expected valid chain with ForbidSecrets=false, got: %v", err)
			}
			if report.ValidEntries != 1 {
				t.Fatalf("expected 1 valid entry, got %d", report.ValidEntries)
			}
		})
	}
}

func TestChainedWriterAndVerifyStream_EdgeCases(t *testing.T) {
	if _, err := NewChainedWriter(nil, "run-1"); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := VerifyStream(nil, VerificationOptions{}); err == nil {
		t.Fatal("expected error for nil reader")
	}

	var buf bytes.Buffer
	cw, err := NewChainedWriter(&buf, "run-edge")
	if err != nil {
		t.Fatalf("NewChainedWriter: %v", err)
	}

	if _, err := cw.Append("   ", nil); err == nil {
		t.Fatal("expected error for empty event")
	}
	if _, err := cw.Append("bad.raw", json.RawMessage(`{invalid`)); err == nil {
		t.Fatal("expected error for invalid json.RawMessage")
	}

	// Nil payload, empty RawMessage, []byte payload, and blank lines in stream.
	if _, err := cw.Append("nil.payload", nil); err != nil {
		t.Fatalf("Append nil: %v", err)
	}
	if _, err := cw.Append("empty.raw", json.RawMessage("   ")); err != nil {
		t.Fatalf("Append empty raw: %v", err)
	}
	if _, err := cw.Append("bytes.payload", []byte(`{"b":2,"a":1}`)); err != nil {
		t.Fatalf("Append bytes: %v", err)
	}

	streamWithBlanks := "\n" + buf.String() + "\n   \n"
	report, err := VerifyStream(strings.NewReader(streamWithBlanks), VerificationOptions{ForbidSecrets: true})
	if err != nil {
		t.Fatalf("VerifyStream with blank lines failed: %v", err)
	}
	if report.ValidEntries != 3 {
		t.Fatalf("expected 3 valid entries, got %d", report.ValidEntries)
	}

	// Empty stream is valid with 0 entries and GenesisHash.
	emptyReport, err := VerifyStream(strings.NewReader(""), VerificationOptions{})
	if err != nil {
		t.Fatalf("VerifyStream empty failed: %v", err)
	}
	if emptyReport.ValidEntries != 0 || emptyReport.FinalHash != GenesisHash {
		t.Fatalf("unexpected empty report: %+v", emptyReport)
	}

	// Writer error does not advance sequence or prevHash.
	failCW, _ := NewChainedWriter(failingWriter{}, "run-fail")
	if _, err := failCW.Append("ev", nil); err == nil {
		t.Fatal("expected write error")
	}
	if failCW.Count() != 0 || failCW.FinalHash() != GenesisHash {
		t.Fatalf("writer state mutated on write failure: count=%d hash=%s", failCW.Count(), failCW.FinalHash())
	}

	// Malformed JSON and missing/invalid fields in VerifyStream.
	badInputs := []string{
		"{not-json}\n",
		`{"seq":1,"timestamp":"2026-12-09T00:00:00Z","run_id":"r","event":"e","payload":{},"prev_hash":"` + GenesisHash + `","hash":"` + GenesisHash + `","extra":1}` + "\n",
		`{"seq":0,"timestamp":"2026-12-09T00:00:00Z","run_id":"r","event":"e","payload":{},"prev_hash":"` + GenesisHash + `","hash":"` + GenesisHash + `"}` + "\n",
		`{"seq":1,"timestamp":"not-a-time","run_id":"r","event":"e","payload":{},"prev_hash":"` + GenesisHash + `","hash":"` + GenesisHash + `"}` + "\n",
		`{"seq":1,"timestamp":"2026-12-09T00:00:00Z","run_id":"r","event":"e","payload":{},"prev_hash":"short","hash":"` + GenesisHash + `"}` + "\n",
	}
	for i, input := range badInputs {
		if _, err := VerifyStream(strings.NewReader(input), VerificationOptions{}); err == nil {
			t.Fatalf("badInput[%d] unexpectedly succeeded", i)
		}
	}
}
