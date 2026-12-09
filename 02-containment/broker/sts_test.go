package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/policy"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
)

type stubOIDCProvider struct {
	calls atomic.Int32
	token string
	err   error
}

func (s *stubOIDCProvider) FetchIDToken(_ context.Context, _ string) (string, error) {
	n := s.calls.Add(1)
	if s.err != nil {
		return "", s.err
	}
	if s.token != "" {
		return s.token, nil
	}
	return fmt.Sprintf("header.payload-%d.sig", n), nil
}

type stubSTSClient struct {
	mu     sync.Mutex
	calls  int32
	inputs []*sts.AssumeRoleWithWebIdentityInput
	expFn  func(call int32) time.Time
	err    error
}

func (s *stubSTSClient) AssumeRoleWithWebIdentity(
	_ context.Context,
	params *sts.AssumeRoleWithWebIdentityInput,
	_ ...func(*sts.Options),
) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.inputs = append(s.inputs, params)
	if s.err != nil {
		return nil, s.err
	}
	exp := time.Date(2026, 12, 8, 20, 15, 0, 0, time.UTC)
	if s.expFn != nil {
		exp = s.expFn(s.calls)
	}
	return &sts.AssumeRoleWithWebIdentityOutput{
		Credentials: &types.Credentials{
			AccessKeyId:     aws.String(fmt.Sprintf("ASIAEXAMPLE%04d", s.calls)),
			SecretAccessKey: aws.String("secret-access-key-value"),
			SessionToken:    aws.String("session-token-value"),
			Expiration:      aws.Time(exp),
		},
	}, nil
}

func TestNewCredentialMinter_RejectsUnscopedPolicy(t *testing.T) {
	oidc := &stubOIDCProvider{}
	stsCli := &stubSTSClient{}

	_, err := NewCredentialMinter("arn:aws:iam::123456789012:role/cellblock", oidc, stsCli, &policy.CompiledPolicy{
		RoleSessionName: "gh-repo-1-task",
	})
	if err == nil {
		t.Fatal("expected fail-closed error when both InlinePolicyJSON and UsedFallbackARN are empty")
	}
}

func TestCredentialMinter_InlinePolicyMode(t *testing.T) {
	const inlineJSON = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::b/*"]}]}`
	const roleARN = "arn:aws:iam::123456789012:role/cellblock-agent"

	oidc := &stubOIDCProvider{token: "hdr.pay.sig"}
	stsCli := &stubSTSClient{}

	minter, err := NewCredentialMinter(roleARN, oidc, stsCli, &policy.CompiledPolicy{
		InlinePolicyJSON: inlineJSON,
		RoleSessionName:  "gh-Kesab2909-cellblock-123-triage",
	})
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}
	minter.now = func() time.Time { return time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC) }

	creds, err := minter.GetCredentials(context.Background())
	if err != nil {
		t.Fatalf("GetCredentials() error: %v", err)
	}
	if creds.AccessKeyId != "ASIAEXAMPLE0001" {
		t.Errorf("AccessKeyId = %q", creds.AccessKeyId)
	}
	if creds.Expiration != "2026-12-08T20:15:00Z" {
		t.Errorf("Expiration = %q, want 2026-12-08T20:15:00Z", creds.Expiration)
	}

	in := stsCli.inputs[0]
	if aws.ToString(in.RoleArn) != roleARN {
		t.Errorf("RoleArn = %q, want %q", aws.ToString(in.RoleArn), roleARN)
	}
	if aws.ToString(in.RoleSessionName) != "gh-Kesab2909-cellblock-123-triage" {
		t.Errorf("RoleSessionName = %q", aws.ToString(in.RoleSessionName))
	}
	if aws.ToInt32(in.DurationSeconds) != 900 {
		t.Errorf("DurationSeconds = %d, want 900", aws.ToInt32(in.DurationSeconds))
	}
	if aws.ToString(in.Policy) != inlineJSON {
		t.Errorf("Policy = %q, want %q", aws.ToString(in.Policy), inlineJSON)
	}
	if in.PolicyArns != nil {
		t.Errorf("expected PolicyArns == nil in inline mode, got %v", in.PolicyArns)
	}
}

func TestCredentialMinter_FallbackARNMode(t *testing.T) {
	const fallbackARN = "arn:aws:iam::123456789012:policy/cellblock-scope-s3-prefix-rw"
	oidc := &stubOIDCProvider{token: "hdr.pay.sig"}
	stsCli := &stubSTSClient{}

	minter, err := NewCredentialMinter("arn:aws:iam::123456789012:role/cellblock-agent", oidc, stsCli, &policy.CompiledPolicy{
		UsedFallbackARN: fallbackARN,
		RoleSessionName: "gh-repo-1-task",
	})
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}
	minter.now = func() time.Time { return time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC) }

	if _, err := minter.GetCredentials(context.Background()); err != nil {
		t.Fatalf("GetCredentials() error: %v", err)
	}

	in := stsCli.inputs[0]
	if in.Policy != nil {
		t.Errorf("expected Policy == nil in fallback mode, got %q", aws.ToString(in.Policy))
	}
	if len(in.PolicyArns) != 1 || aws.ToString(in.PolicyArns[0].Arn) != fallbackARN {
		t.Errorf("PolicyArns = %v, want [%s]", in.PolicyArns, fallbackARN)
	}
}

func TestCredentialMinter_CacheAndPreExpiryRefresh(t *testing.T) {
	baseTime := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	exp1 := baseTime.Add(15 * time.Minute)
	exp2 := baseTime.Add(30 * time.Minute)

	var clockMu sync.Mutex
	curTime := baseTime

	oidc := &stubOIDCProvider{}
	stsCli := &stubSTSClient{
		expFn: func(call int32) time.Time {
			if call == 1 {
				return exp1
			}
			return exp2
		},
	}

	minter, err := NewCredentialMinter("arn:aws:iam::123456789012:role/cellblock-agent", oidc, stsCli, &policy.CompiledPolicy{
		InlinePolicyJSON: `{"Version":"2012-10-17","Statement":[]}`,
		RoleSessionName:  "gh-repo-1-task",
	})
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}
	minter.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// 5 sequential calls well before Expiration - 60s should invoke OIDC & STS once.
	for i := 0; i < 5; i++ {
		creds, err := minter.GetCredentials(context.Background())
		if err != nil {
			t.Fatalf("call %d error: %v", i, err)
		}
		if creds.AccessKeyId != "ASIAEXAMPLE0001" {
			t.Fatalf("call %d AccessKeyId = %q, want ASIAEXAMPLE0001", i, creds.AccessKeyId)
		}
	}
	if oidc.calls.Load() != 1 || stsCli.calls != 1 {
		t.Fatalf("expected 1 OIDC & 1 STS call, got oidc=%d sts=%d", oidc.calls.Load(), stsCli.calls)
	}

	// Advance clock to Expiration - 59s -> must rotate credentials.
	clockMu.Lock()
	curTime = exp1.Add(-59 * time.Second)
	clockMu.Unlock()

	creds2, err := minter.GetCredentials(context.Background())
	if err != nil {
		t.Fatalf("post-refresh call error: %v", err)
	}
	if creds2.AccessKeyId != "ASIAEXAMPLE0002" {
		t.Errorf("AccessKeyId = %q, want ASIAEXAMPLE0002", creds2.AccessKeyId)
	}
	if oidc.calls.Load() != 2 || stsCli.calls != 2 {
		t.Errorf("expected 2 OIDC & 2 STS calls after rotation, got oidc=%d sts=%d", oidc.calls.Load(), stsCli.calls)
	}
}

func TestCredentialMinter_ConcurrentAccessAndErrorSanitization(t *testing.T) {
	oidc := &stubOIDCProvider{token: "super-secret-jwt-should-not-leak"}
	stsCli := &stubSTSClient{}

	minter, err := NewCredentialMinter("arn:aws:iam::123456789012:role/cellblock-agent", oidc, stsCli, &policy.CompiledPolicy{
		InlinePolicyJSON: `{"Version":"2012-10-17","Statement":[]}`,
		RoleSessionName:  "gh-repo-1-task",
	})
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}
	minter.now = func() time.Time { return time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC) }

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			creds, err := minter.GetCredentials(context.Background())
			if err != nil {
				t.Errorf("concurrent GetCredentials error: %v", err)
				return
			}
			if creds.AccessKeyId != "ASIAEXAMPLE0001" {
				t.Errorf("unexpected AccessKeyId %q", creds.AccessKeyId)
			}
		}()
	}
	wg.Wait()

	if oidc.calls.Load() != 1 || stsCli.calls != 1 {
		t.Errorf("expected singleflight mint under mutex, got oidc=%d sts=%d", oidc.calls.Load(), stsCli.calls)
	}

	// Verify STS errors never leak the WebIdentityToken.
	errMinter, err := NewCredentialMinter("arn:aws:iam::123456789012:role/cellblock-agent", oidc, &stubSTSClient{
		err: errors.New("echo super-secret-jwt-should-not-leak"),
	}, &policy.CompiledPolicy{
		InlinePolicyJSON: `{"Version":"2012-10-17","Statement":[]}`,
		RoleSessionName:  "gh-repo-1-task",
	})
	if err != nil {
		t.Fatalf("NewCredentialMinter() error: %v", err)
	}
	_, err = errMinter.GetCredentials(context.Background())
	if err == nil {
		t.Fatal("expected STS error")
	}
	if strings.Contains(err.Error(), "super-secret-jwt-should-not-leak") {
		t.Fatalf("STS error leaked WebIdentityToken: %v", err)
	}
}
