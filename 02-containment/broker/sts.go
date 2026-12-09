package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/policy"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
)

const (
	// RefreshBuffer is the pre-expiry window during which cached STS credentials are rotated.
	RefreshBuffer = 60 * time.Second

	// STSSessionDurationSeconds is the minimum DurationSeconds accepted by sts:AssumeRoleWithWebIdentity.
	STSSessionDurationSeconds int32 = 900
)

// ECSCredentialsResponse matches the AWS ECS Container Credentials JSON contract
// consumed by AWS SDK v2 via AWS_CONTAINER_CREDENTIALS_FULL_URI.
type ECSCredentialsResponse struct {
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
	RoleArn         string `json:"RoleArn,omitempty"`
}

// STSAssumeClient abstracts sts.Client.AssumeRoleWithWebIdentity for testing.
type STSAssumeClient interface {
	AssumeRoleWithWebIdentity(ctx context.Context, params *sts.AssumeRoleWithWebIdentityInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error)
}

// CredentialMinter exchanges GitHub OIDC JWTs and a compiled containment policy
// for short-lived AWS STS credentials, caching them until RefreshBuffer before expiry.
type CredentialMinter struct {
	roleARN   string
	oidc      OIDCTokenProvider
	stsClient STSAssumeClient
	compiled  *policy.CompiledPolicy
	now       func() time.Time

	mu        sync.Mutex
	cached    *ECSCredentialsResponse
	expiresAt time.Time
}

// NewCredentialMinter validates dependencies and policy scoping invariants before
// constructing a CredentialMinter. It fails closed if both InlinePolicyJSON and
// UsedFallbackARN are empty.
func NewCredentialMinter(roleARN string, oidc OIDCTokenProvider, stsClient STSAssumeClient, compiled *policy.CompiledPolicy) (*CredentialMinter, error) {
	if strings.TrimSpace(roleARN) == "" {
		return nil, errors.New("roleARN must not be empty")
	}
	if oidc == nil {
		return nil, errors.New("oidc provider must not be nil")
	}
	if stsClient == nil {
		return nil, errors.New("stsClient must not be nil")
	}
	if compiled == nil {
		return nil, errors.New("compiled policy must not be nil")
	}
	if compiled.InlinePolicyJSON == "" && compiled.UsedFallbackARN == "" {
		return nil, errors.New("refusing to mint unscoped STS session: both InlinePolicyJSON and UsedFallbackARN are empty")
	}
	if strings.TrimSpace(compiled.RoleSessionName) == "" {
		return nil, errors.New("compiled policy missing RoleSessionName")
	}

	return &CredentialMinter{
		roleARN:   roleARN,
		oidc:      oidc,
		stsClient: stsClient,
		compiled:  compiled,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// NewLiveSTSClient creates an AWS STS client configured with AnonymousCredentials
// so the broker never falls back to ambient host/runner credentials.
func NewLiveSTSClient(ctx context.Context, region string) (*sts.Client, error) {
	if strings.TrimSpace(region) == "" {
		return nil, errors.New("AWS region must not be empty")
	}
	cfg, err := config.LoadDefaultConfig(
		ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(aws.AnonymousCredentials{}),
	)
	if err != nil {
		return nil, fmt.Errorf("load anonymous AWS config for STS: %w", err)
	}
	return sts.NewFromConfig(cfg), nil
}

// GetCredentials returns valid cached STS credentials or atomically mints a new
// scoped STS session when uncached or within RefreshBuffer of expiration.
func (m *CredentialMinter) GetCredentials(ctx context.Context) (*ECSCredentialsResponse, error) {
	if m == nil {
		return nil, errors.New("credential minter is nil")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cached != nil && m.now().Add(RefreshBuffer).Before(m.expiresAt) {
		cp := *m.cached
		return &cp, nil
	}

	jwt, err := m.oidc.FetchIDToken(ctx, DefaultOIDCAudience)
	if err != nil {
		return nil, fmt.Errorf("fetch OIDC token for STS exchange: %w", err)
	}

	input := &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(m.roleARN),
		RoleSessionName:  aws.String(m.compiled.RoleSessionName),
		WebIdentityToken: aws.String(jwt),
		DurationSeconds:  aws.Int32(STSSessionDurationSeconds),
	}

	switch {
	case m.compiled.InlinePolicyJSON != "":
		input.Policy = aws.String(m.compiled.InlinePolicyJSON)
	case m.compiled.UsedFallbackARN != "":
		input.PolicyArns = []types.PolicyDescriptorType{
			{Arn: aws.String(m.compiled.UsedFallbackARN)},
		}
	default:
		return nil, errors.New("refusing to mint unscoped STS session: no policy or fallback ARN")
	}

	out, err := m.stsClient.AssumeRoleWithWebIdentity(ctx, input)
	if err != nil {
		// Return a sanitized error with AWS API error code/message; never echo WebIdentityToken or credentials.
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) {
			return nil, fmt.Errorf("sts AssumeRoleWithWebIdentity failed (%s): %s", apiErr.ErrorCode(), apiErr.ErrorMessage())
		}
		return nil, errors.New("sts AssumeRoleWithWebIdentity call failed")
	}
	if out == nil || out.Credentials == nil {
		return nil, errors.New("sts AssumeRoleWithWebIdentity returned empty credentials")
	}

	creds := out.Credentials
	if creds.AccessKeyId == nil || creds.SecretAccessKey == nil || creds.SessionToken == nil || creds.Expiration == nil {
		return nil, errors.New("sts AssumeRoleWithWebIdentity returned incomplete credential fields")
	}
	if *creds.AccessKeyId == "" || *creds.SecretAccessKey == "" || *creds.SessionToken == "" {
		return nil, errors.New("sts AssumeRoleWithWebIdentity returned empty credential values")
	}

	exp := creds.Expiration.UTC()
	resp := ECSCredentialsResponse{
		AccessKeyId:     *creds.AccessKeyId,
		SecretAccessKey: *creds.SecretAccessKey,
		Token:           *creds.SessionToken,
		Expiration:      exp.Format(time.RFC3339),
		RoleArn:         m.roleARN,
	}

	m.cached = &resp
	m.expiresAt = exp

	cp := resp
	return &cp, nil
}
