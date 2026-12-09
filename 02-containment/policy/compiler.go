package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// MaxSTSInlinePolicyBytes is AWS STS's hard 2,048-character limit on the inline Policy parameter.
const MaxSTSInlinePolicyBytes = 2048

const iamPolicyVersion = "2012-10-17"

var (
	// ErrPolicyExceedsSTSLimit is returned when the compacted inline policy exceeds 2,048 bytes
	// and no fallback_scope_profile is configured.
	ErrPolicyExceedsSTSLimit = errors.New("compiled IAM policy exceeds AWS STS 2048-byte inline limit")
	// ErrUnknownFallbackProfile is returned when fallback_scope_profile is not found in the trusted registry.
	ErrUnknownFallbackProfile = errors.New("unknown fallback_scope_profile")
	// ErrInvalidFallbackARN is returned when a fallback_scope_profile maps to a malformed IAM policy ARN.
	ErrInvalidFallbackARN = errors.New("invalid fallback IAM managed policy ARN")

	iamManagedPolicyARNRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}|aws):policy/[a-zA-Z0-9+=,.@/_-]+$`)
)

// IAMPolicyDocument represents a canonical AWS IAM session policy document.
type IAMPolicyDocument struct {
	Version   string         `json:"Version"`
	Statement []IAMStatement `json:"Statement"`
}

// IAMStatement represents a single compacted IAM statement inside an IAMPolicyDocument.
type IAMStatement struct {
	Effect    string                         `json:"Effect"`
	Action    []string                       `json:"Action"`
	Resource  []string                       `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

// CompiledPolicy holds the compacted inline IAM policy, its SHA-256 digest,
// derived RoleSessionName, and any fallback managed policy ARN used.
type CompiledPolicy struct {
	InlinePolicyJSON  string
	InlinePolicyBytes int
	PolicySHA256      string
	RoleSessionName   string
	UsedFallbackARN   string
}

// Compile validates spec, builds a deterministic RoleSessionName, compacts IAM statements
// with sanitized runtime context, and enforces AWS STS's 2,048-byte inline policy limit.
// If the compacted policy exceeds 2,048 bytes, it either resolves a vetted managed policy ARN
// from profileRegistry or fails closed.
func Compile(spec *CageSpec, ctx RuntimeContext, profileRegistry map[string]string) (*CompiledPolicy, error) {
	if spec == nil {
		return nil, errors.New("cannot compile nil CageSpec")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy before compile: %w", err)
	}

	sessionName, err := BuildRoleSessionName(spec.AWS.SessionNamePrefix, ctx.Repo, ctx.RunID, spec.Task.Name)
	if err != nil {
		return nil, fmt.Errorf("build RoleSessionName: %w", err)
	}

	compacted, err := compactStatements(spec.AWS.Permissions, ctx)
	if err != nil {
		return nil, fmt.Errorf("compact IAM statements: %w", err)
	}

	rawJSON, sha256Hex, err := renderCanonicalPolicy(compacted)
	if err != nil {
		return nil, err
	}

	policyBytes := len(rawJSON)
	if policyBytes <= MaxSTSInlinePolicyBytes {
		return &CompiledPolicy{
			InlinePolicyJSON:  rawJSON,
			InlinePolicyBytes: policyBytes,
			PolicySHA256:      sha256Hex,
			RoleSessionName:   sessionName,
		}, nil
	}

	profile := spec.AWS.FallbackScopeProfile
	if profile == "" {
		return nil, fmt.Errorf("%w: %d bytes (limit %d) with no fallback_scope_profile configured",
			ErrPolicyExceedsSTSLimit, policyBytes, MaxSTSInlinePolicyBytes)
	}

	arn, ok := profileRegistry[profile]
	if !ok {
		return nil, fmt.Errorf("%w: profile %q is not registered", ErrUnknownFallbackProfile, profile)
	}
	if strings.TrimSpace(arn) == "" || !iamManagedPolicyARNRe.MatchString(arn) {
		return nil, fmt.Errorf("%w (%w): profile %q mapped to invalid ARN %q",
			ErrInvalidFallbackARN, ErrUnknownFallbackProfile, profile, arn)
	}

	return &CompiledPolicy{
		InlinePolicyJSON:  "",
		InlinePolicyBytes: policyBytes,
		PolicySHA256:      sha256Hex,
		RoleSessionName:   sessionName,
		UsedFallbackARN:   arn,
	}, nil
}

// LoadProfileRegistryFromEnv loads trusted fallback scope profile ARNs from
// CELLBLOCK_SCOPE_PROFILES_JSON and individual CELLBLOCK_PROFILE_* environment variables.
func LoadProfileRegistryFromEnv() map[string]string {
	registry := make(map[string]string)

	if raw := strings.TrimSpace(os.Getenv("CELLBLOCK_SCOPE_PROFILES_JSON")); raw != "" {
		var parsed map[string]string
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			for k, v := range parsed {
				if k != "" && v != "" {
					registry[k] = v
				}
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv("CELLBLOCK_PROFILE_S3_PREFIX_RW")); v != "" {
		registry["s3-prefix-rw"] = v
	}
	if v := strings.TrimSpace(os.Getenv("CELLBLOCK_PROFILE_READONLY_DESCRIBE")); v != "" {
		registry["readonly-describe"] = v
	}

	return registry
}

type statementGroup struct {
	effect     string
	resources  []string
	conditions map[string]map[string][]string
	condJSON   string
	actionSet  map[string]struct{}
}

func compactStatements(stmts []PermissionStatement, ctx RuntimeContext) ([]IAMStatement, error) {
	if len(stmts) == 0 {
		return nil, errors.New("cannot compact empty permission statements")
	}

	groups := make(map[string]*statementGroup, len(stmts))

	for i, stmt := range stmts {
		if !strings.EqualFold(strings.TrimSpace(stmt.Effect), "Allow") {
			return nil, fmt.Errorf("statement[%d]: only \"Allow\" effect is permitted, got %q", i, stmt.Effect)
		}
		effect := "Allow"

		if len(stmt.Actions) == 0 {
			return nil, fmt.Errorf("statement[%d]: at least one action is required", i)
		}
		normActions := make([]string, 0, len(stmt.Actions))
		for j, act := range stmt.Actions {
			norm, err := normalizeIAMAction(act)
			if err != nil {
				return nil, fmt.Errorf("statement[%d].actions[%d]: %w", i, j, err)
			}
			normActions = append(normActions, norm)
		}

		if len(stmt.Resources) == 0 {
			return nil, fmt.Errorf("statement[%d]: at least one resource is required", i)
		}
		resSet := make(map[string]struct{}, len(stmt.Resources))
		for j, res := range stmt.Resources {
			interp, err := InterpolateString(res, ctx)
			if err != nil {
				return nil, fmt.Errorf("statement[%d].resources[%d]: %w", i, j, err)
			}
			if err := validateARN(interp); err != nil {
				return nil, fmt.Errorf("statement[%d].resources[%d] (%q): %w", i, j, interp, err)
			}
			resSet[interp] = struct{}{}
		}
		resources := sortedKeys(resSet)

		conds, err := interpolateConditions(stmt.Conditions, ctx)
		if err != nil {
			return nil, fmt.Errorf("statement[%d].conditions: %w", i, err)
		}

		resJSON, err := json.Marshal(resources)
		if err != nil {
			return nil, fmt.Errorf("marshal resources key: %w", err)
		}
		condJSONBytes, err := json.Marshal(conds)
		if err != nil {
			return nil, fmt.Errorf("marshal conditions key: %w", err)
		}
		condJSON := string(condJSONBytes)

		groupKey := effect + "\x00" + string(resJSON) + "\x00" + condJSON
		grp, exists := groups[groupKey]
		if !exists {
			grp = &statementGroup{
				effect:     effect,
				resources:  resources,
				conditions: conds,
				condJSON:   condJSON,
				actionSet:  make(map[string]struct{}, len(normActions)),
			}
			groups[groupKey] = grp
		}
		for _, act := range normActions {
			grp.actionSet[act] = struct{}{}
		}
	}

	result := make([]IAMStatement, 0, len(groups))
	for _, grp := range groups {
		result = append(result, IAMStatement{
			Effect:    grp.effect,
			Action:    sortedKeys(grp.actionSet),
			Resource:  grp.resources,
			Condition: grp.conditions,
		})
	}

	// Sort deterministically by (Resource[0], Action[0]) with full-slice tie-breakers.
	sort.Slice(result, func(i, j int) bool {
		if result[i].Resource[0] != result[j].Resource[0] {
			return result[i].Resource[0] < result[j].Resource[0]
		}
		if result[i].Action[0] != result[j].Action[0] {
			return result[i].Action[0] < result[j].Action[0]
		}
		ri := strings.Join(result[i].Resource, "\x00")
		rj := strings.Join(result[j].Resource, "\x00")
		if ri != rj {
			return ri < rj
		}
		ai := strings.Join(result[i].Action, "\x00")
		aj := strings.Join(result[j].Action, "\x00")
		if ai != aj {
			return ai < aj
		}
		ci, _ := json.Marshal(result[i].Condition)
		cj, _ := json.Marshal(result[j].Condition)
		return string(ci) < string(cj)
	})

	return result, nil
}

func normalizeIAMAction(action string) (string, error) {
	parts := strings.SplitN(action, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("malformed IAM action %q: expected service:Action", action)
	}
	return strings.ToLower(parts[0]) + ":" + parts[1], nil
}

func interpolateConditions(raw map[string]map[string][]string, ctx RuntimeContext) (map[string]map[string][]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	out := make(map[string]map[string][]string, len(raw))
	for op, kv := range raw {
		if strings.TrimSpace(op) == "" {
			return nil, errors.New("empty condition operator")
		}
		normKV := make(map[string][]string, len(kv))
		for key, vals := range kv {
			if strings.TrimSpace(key) == "" {
				return nil, fmt.Errorf("empty condition key under operator %q", op)
			}
			valSet := make(map[string]struct{}, len(vals))
			for _, v := range vals {
				interp, err := InterpolateString(v, ctx)
				if err != nil {
					return nil, fmt.Errorf("condition[%q][%q]: %w", op, key, err)
				}
				valSet[interp] = struct{}{}
			}
			normKV[key] = sortedKeys(valSet)
		}
		out[op] = normKV
	}
	return out, nil
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func renderCanonicalPolicy(stmts []IAMStatement) (rawJSON string, sha256Hex string, err error) {
	doc := IAMPolicyDocument{
		Version:   iamPolicyVersion,
		Statement: stmts,
	}
	rawBytes, err := json.Marshal(doc)
	if err != nil {
		return "", "", fmt.Errorf("marshal canonical IAM policy: %w", err)
	}
	sum := sha256.Sum256(rawBytes)
	return string(rawBytes), hex.EncodeToString(sum[:]), nil
}
