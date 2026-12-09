package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// SupportedSchemaVersion is the only accepted cage.yml schema version.
	SupportedSchemaVersion = "1"

	// DefaultMaxDurationSeconds is the default task timeout when omitted.
	DefaultMaxDurationSeconds = 900
	// MinDurationSeconds is the minimum allowed task timeout.
	MinDurationSeconds = 60
	// MaxDurationSeconds is the maximum allowed task timeout (STS minimum).
	MaxDurationSeconds = 900

	// DefaultScratchDir is the default writable scratch directory inside the sandbox.
	DefaultScratchDir = "/tmp/cellblock-work"

	// DefaultSessionNamePrefix is the default prefix for sts:RoleSessionName.
	DefaultSessionNamePrefix = "gh"

	// DefaultDNSRateLimitPerSec is the default per-second DNS query rate limit.
	DefaultDNSRateLimitPerSec = 10
	// MinDNSRateLimitPerSec is the minimum allowed DNS rate limit.
	MinDNSRateLimitPerSec = 1
	// MaxDNSRateLimitPerSec is the maximum allowed DNS rate limit.
	MaxDNSRateLimitPerSec = 100
)

var (
	taskNameRe          = regexp.MustCompile(`^[a-zA-Z0-9+=,.@-]{1,32}$`)
	awsRegionRe         = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
	sessionNamePrefixRe = regexp.MustCompile(`^[a-zA-Z0-9+=,.@-]{1,16}$`)
	profileKeyRe        = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	iamActionRe         = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9*]+$`)
	fqdnRe              = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	tldAlphaRe          = regexp.MustCompile(`^[a-z]{2,63}$`)
)

// CageSpec represents the top-level structure of a cage.yml policy file.
type CageSpec struct {
	Version string      `yaml:"version"`
	Task    TaskSpec    `yaml:"task"`
	AWS     AWSSpec     `yaml:"aws"`
	Network NetworkSpec `yaml:"network"`
	GitHub  GitHubSpec  `yaml:"github"`
}

// TaskSpec defines the bounded execution parameters for the contained task.
type TaskSpec struct {
	Name               string `yaml:"name"`
	MaxDurationSeconds int    `yaml:"max_duration_seconds"`
	ScratchDir         string `yaml:"scratch_dir"`
}

// AWSSpec defines the AWS region, session naming, and scoped IAM permissions.
type AWSSpec struct {
	Region               string                `yaml:"region"`
	SessionNamePrefix    string                `yaml:"session_name_prefix"`
	FallbackScopeProfile string                `yaml:"fallback_scope_profile"`
	Permissions          []PermissionStatement `yaml:"permissions"`
}

// PermissionStatement represents a single allow-only IAM policy statement.
type PermissionStatement struct {
	Effect     string                         `yaml:"effect"`
	Actions    []string                       `yaml:"actions"`
	Resources  []string                       `yaml:"resources"`
	Conditions map[string]map[string][]string `yaml:"conditions,omitempty"`
}

// NetworkSpec defines the egress DNS allowlist and network containment controls.
type NetworkSpec struct {
	AllowDomains       []string `yaml:"allow_domains"`
	DNSRateLimitPerSec int      `yaml:"dns_rate_limit_per_sec"`
	BlockIPv6          *bool    `yaml:"block_ipv6"`
}

// GitHubSpec defines controls for GitHub comment posting and secret redaction.
type GitHubSpec struct {
	AllowComment  bool  `yaml:"allow_comment"`
	RedactSecrets *bool `yaml:"redact_secrets"`
}

// IsIPv6Blocked returns whether IPv6 is disabled inside the containment netns.
// Defaults to true when network.block_ipv6 is omitted.
func (s *CageSpec) IsIPv6Blocked() bool {
	if s == nil || s.Network.BlockIPv6 == nil {
		return true
	}
	return *s.Network.BlockIPv6
}

// ShouldRedactSecrets returns whether secret redaction is enforced on GitHub comments.
// Defaults to true when github.redact_secrets is omitted.
func (s *CageSpec) ShouldRedactSecrets() bool {
	if s == nil || s.GitHub.RedactSecrets == nil {
		return true
	}
	return *s.GitHub.RedactSecrets
}

// LoadFile reads a cage.yml file from disk and performs strict fail-closed parsing and validation.
func LoadFile(path string) (*CageSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return ParseAndValidate(data)
}

// ParseAndValidate decodes YAML bytes with strict unknown-field rejection,
// ensures no trailing YAML documents exist, applies defaults, and validates all invariants.
func ParseAndValidate(data []byte) (*CageSpec, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("cage.yml is empty")
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var spec CageSpec
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("parse cage.yml: %w", err)
	}

	// Reject multi-document YAML streams to prevent YAML smuggling.
	var trailing struct{}
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("parse cage.yml: unexpected trailing YAML document")
		}
		return nil, fmt.Errorf("parse cage.yml: unexpected trailing content: %w", err)
	}

	spec.applyDefaults()
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &spec, nil
}

func (s *CageSpec) applyDefaults() {
	if s.Task.MaxDurationSeconds == 0 {
		s.Task.MaxDurationSeconds = DefaultMaxDurationSeconds
	}
	if s.Task.ScratchDir == "" {
		s.Task.ScratchDir = DefaultScratchDir
	}
	if s.AWS.SessionNamePrefix == "" {
		s.AWS.SessionNamePrefix = DefaultSessionNamePrefix
	}
	if s.Network.DNSRateLimitPerSec == 0 {
		s.Network.DNSRateLimitPerSec = DefaultDNSRateLimitPerSec
	}
}

// Validate enforces all fail-closed structural and security invariants on the parsed CageSpec.
func (s *CageSpec) Validate() error {
	if s == nil {
		return errors.New("cage spec is nil")
	}

	if s.Version != SupportedSchemaVersion {
		return fmt.Errorf("invalid version %q: must be %q", s.Version, SupportedSchemaVersion)
	}

	if err := s.validateTask(); err != nil {
		return err
	}
	if err := s.validateAWS(); err != nil {
		return err
	}
	if err := s.validateNetwork(); err != nil {
		return err
	}
	if err := s.validateGitHub(); err != nil {
		return err
	}

	return nil
}

func (s *CageSpec) validateTask() error {
	if !taskNameRe.MatchString(s.Task.Name) {
		return fmt.Errorf("invalid task.name %q: must match %s", s.Task.Name, taskNameRe.String())
	}

	if s.Task.MaxDurationSeconds < MinDurationSeconds || s.Task.MaxDurationSeconds > MaxDurationSeconds {
		return fmt.Errorf("invalid task.max_duration_seconds %d: must be in [%d, %d]",
			s.Task.MaxDurationSeconds, MinDurationSeconds, MaxDurationSeconds)
	}

	if err := validateScratchDir(s.Task.ScratchDir); err != nil {
		return err
	}

	return nil
}

func validateScratchDir(p string) error {
	if strings.ContainsRune(p, '\x00') || strings.TrimSpace(p) != p {
		return fmt.Errorf("invalid task.scratch_dir %q: contains illegal characters or surrounding whitespace", p)
	}
	if filepath.Clean(p) != p {
		return fmt.Errorf("invalid task.scratch_dir %q: path must be clean without traversal or redundant slashes", p)
	}
	if !strings.HasPrefix(p, "/tmp/") && !strings.HasPrefix(p, "/var/tmp/") {
		return fmt.Errorf("invalid task.scratch_dir %q: must be strictly inside /tmp/ or /var/tmp/", p)
	}
	if gw := os.Getenv("GITHUB_WORKSPACE"); gw != "" {
		cleanGW := filepath.Clean(gw)
		if p == cleanGW || strings.HasPrefix(p, cleanGW+"/") {
			return fmt.Errorf("invalid task.scratch_dir %q: must not reside inside GITHUB_WORKSPACE (%q)", p, cleanGW)
		}
	}
	return nil
}

func (s *CageSpec) validateAWS() error {
	if !awsRegionRe.MatchString(s.AWS.Region) {
		return fmt.Errorf("invalid aws.region %q: must match %s", s.AWS.Region, awsRegionRe.String())
	}

	if !sessionNamePrefixRe.MatchString(s.AWS.SessionNamePrefix) {
		return fmt.Errorf("invalid aws.session_name_prefix %q: must match %s", s.AWS.SessionNamePrefix, sessionNamePrefixRe.String())
	}

	if s.AWS.FallbackScopeProfile != "" && !profileKeyRe.MatchString(s.AWS.FallbackScopeProfile) {
		return fmt.Errorf("invalid aws.fallback_scope_profile %q: must match %s", s.AWS.FallbackScopeProfile, profileKeyRe.String())
	}

	if len(s.AWS.Permissions) == 0 {
		return errors.New("invalid aws.permissions: at least one permission statement is required")
	}

	for i := range s.AWS.Permissions {
		if err := validatePermissionStatement(i, &s.AWS.Permissions[i]); err != nil {
			return err
		}
	}

	return nil
}

func validatePermissionStatement(idx int, stmt *PermissionStatement) error {
	if !strings.EqualFold(strings.TrimSpace(stmt.Effect), "Allow") {
		return fmt.Errorf("invalid aws.permissions[%d].effect %q: only \"Allow\" is permitted", idx, stmt.Effect)
	}
	stmt.Effect = "Allow"

	if len(stmt.Actions) == 0 {
		return fmt.Errorf("invalid aws.permissions[%d].actions: at least one action is required", idx)
	}
	for j, action := range stmt.Actions {
		if strings.Contains(action, "*") {
			return fmt.Errorf("invalid aws.permissions[%d].actions[%d] %q: wildcard actions are forbidden", idx, j, action)
		}
		if !iamActionRe.MatchString(action) {
			return fmt.Errorf("invalid aws.permissions[%d].actions[%d] %q: must match %s", idx, j, action, iamActionRe.String())
		}
	}

	if len(stmt.Resources) == 0 {
		return fmt.Errorf("invalid aws.permissions[%d].resources: at least one resource is required", idx)
	}
	for j, res := range stmt.Resources {
		if err := validateARN(res); err != nil {
			return fmt.Errorf("invalid aws.permissions[%d].resources[%d] %q: %w", idx, j, res, err)
		}
	}

	for op, kv := range stmt.Conditions {
		if strings.TrimSpace(op) == "" {
			return fmt.Errorf("invalid aws.permissions[%d].conditions: empty condition operator", idx)
		}
		if len(kv) == 0 {
			return fmt.Errorf("invalid aws.permissions[%d].conditions[%q]: empty condition map", idx, op)
		}
		for key, vals := range kv {
			if strings.TrimSpace(key) == "" {
				return fmt.Errorf("invalid aws.permissions[%d].conditions[%q]: empty condition key", idx, op)
			}
			if len(vals) == 0 {
				return fmt.Errorf("invalid aws.permissions[%d].conditions[%q][%q]: at least one condition value is required", idx, op, key)
			}
		}
	}

	return nil
}

func validateARN(arn string) error {
	if strings.ContainsAny(arn, " \t\r\n\x00") {
		return errors.New("ARN must not contain whitespace or control characters")
	}
	if !strings.HasPrefix(arn, "arn:aws:") {
		return errors.New("ARN must begin with \"arn:aws:\"")
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 {
		return errors.New("ARN must contain 6 colon-separated sections")
	}
	if parts[2] == "" {
		return errors.New("ARN service section must not be empty")
	}
	if parts[5] == "" {
		return errors.New("ARN resource section must not be empty")
	}
	if parts[5] == "*" || strings.HasPrefix(parts[5], "*/") {
		return errors.New("ARN resource section must not be a bare wildcard")
	}
	return nil
}

func (s *CageSpec) validateNetwork() error {
	if len(s.Network.AllowDomains) == 0 {
		return errors.New("invalid network.allow_domains: at least one FQDN is required")
	}

	for i, raw := range s.Network.AllowDomains {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if err := validateFQDN(norm); err != nil {
			return fmt.Errorf("invalid network.allow_domains[%d] %q: %w", i, raw, err)
		}
		s.Network.AllowDomains[i] = norm
	}

	if s.Network.DNSRateLimitPerSec < MinDNSRateLimitPerSec || s.Network.DNSRateLimitPerSec > MaxDNSRateLimitPerSec {
		return fmt.Errorf("invalid network.dns_rate_limit_per_sec %d: must be in [%d, %d]",
			s.Network.DNSRateLimitPerSec, MinDNSRateLimitPerSec, MaxDNSRateLimitPerSec)
	}

	return nil
}

func validateFQDN(domain string) error {
	if len(domain) == 0 || len(domain) > 253 {
		return errors.New("domain length must be in [1, 253]")
	}
	if net.ParseIP(domain) != nil {
		return errors.New("IP literals are not permitted in allow_domains")
	}
	if !fqdnRe.MatchString(domain) {
		return errors.New("must be a concrete lowercase FQDN without wildcards, schemes, ports, or paths")
	}
	labels := strings.Split(domain, ".")
	tld := labels[len(labels)-1]
	if !tldAlphaRe.MatchString(tld) {
		return errors.New("top-level domain must be 2-63 lowercase alphabetic characters")
	}
	return nil
}

func (s *CageSpec) validateGitHub() error {
	if s.GitHub.AllowComment && !s.ShouldRedactSecrets() {
		return errors.New("invalid github configuration: github.redact_secrets cannot be false when github.allow_comment is true")
	}
	return nil
}
