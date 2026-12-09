package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	// ErrUnknownTemplateVar is returned when an unrecognized ${...} placeholder is encountered.
	ErrUnknownTemplateVar = errors.New("unknown template variable")
	// ErrPathTraversal is returned when a sanitized template variable contains "..".
	ErrPathTraversal = errors.New("template variable contains path traversal sequence")
	// ErrEmptyTemplateVar is returned when a template variable is empty after sanitization.
	ErrEmptyTemplateVar = errors.New("template variable is empty after sanitization")
	// ErrMalformedTemplate is returned when a template string contains an unclosed or nested "${" token.
	ErrMalformedTemplate = errors.New("malformed template placeholder")
)

const maxRoleSessionNameLen = 64

var (
	templateTokenRe = regexp.MustCompile(`\$\{([^}]*)\}`)
	roleSessionRe   = regexp.MustCompile(`^[a-zA-Z0-9+=,.@-]{2,64}$`)
)

// RuntimeContext holds untrusted CI/CD metadata interpolated into scoped IAM policies.
type RuntimeContext struct {
	Repo  string
	RunID string
}

// SanitizeVar normalizes and sanitizes a runtime context variable for safe IAM ARN/Condition interpolation.
// It replaces '/' with '_', strips all characters outside [a-zA-Z0-9._-], and rejects
// path traversal ("..") or empty results.
func SanitizeVar(name, raw string) (string, error) {
	replaced := strings.ReplaceAll(raw, "/", "_")

	var b strings.Builder
	b.Grow(len(replaced))
	for i := 0; i < len(replaced); i++ {
		c := replaced[i]
		if isAllowedTemplateChar(c) {
			b.WriteByte(c)
		}
	}

	sanitized := b.String()
	if strings.Contains(sanitized, "..") {
		return "", fmt.Errorf("%w: %s", ErrPathTraversal, name)
	}
	if sanitized == "" {
		return "", fmt.Errorf("%w: %s", ErrEmptyTemplateVar, name)
	}
	return sanitized, nil
}

func isAllowedTemplateChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '.' || c == '_' || c == '-'
}

// InterpolateString expands ${repo} and ${run_id} placeholders in tmpl using sanitized values from ctx.
// Any unknown placeholder returns ErrUnknownTemplateVar, and any unclosed "${" returns ErrMalformedTemplate.
func InterpolateString(tmpl string, ctx RuntimeContext) (string, error) {
	matches := templateTokenRe.FindAllStringSubmatchIndex(tmpl, -1)
	if len(matches) == 0 {
		if strings.Contains(tmpl, "${") {
			return "", fmt.Errorf("%w: unclosed placeholder in %q", ErrMalformedTemplate, tmpl)
		}
		return tmpl, nil
	}

	var b strings.Builder
	b.Grow(len(tmpl))
	lastIdx := 0

	for _, m := range matches {
		// m[0]:m[1] is the full ${...} match; m[2]:m[3] is the inner key.
		literal := tmpl[lastIdx:m[0]]
		if strings.Contains(literal, "${") {
			return "", fmt.Errorf("%w: unclosed placeholder in %q", ErrMalformedTemplate, tmpl)
		}
		b.WriteString(literal)

		key := tmpl[m[2]:m[3]]
		if strings.Contains(key, "${") {
			return "", fmt.Errorf("%w: nested placeholder in %q", ErrMalformedTemplate, tmpl)
		}

		var val string
		var err error
		switch key {
		case "repo":
			val, err = SanitizeVar("repo", ctx.Repo)
		case "run_id":
			val, err = SanitizeVar("run_id", ctx.RunID)
		default:
			return "", fmt.Errorf("%w: ${%s}", ErrUnknownTemplateVar, key)
		}
		if err != nil {
			return "", err
		}

		b.WriteString(val)
		lastIdx = m[1]
	}

	tail := tmpl[lastIdx:]
	if strings.Contains(tail, "${") {
		return "", fmt.Errorf("%w: unclosed placeholder in %q", ErrMalformedTemplate, tmpl)
	}
	b.WriteString(tail)

	return b.String(), nil
}

// BuildRoleSessionName constructs a deterministic AWS STS RoleSessionName
// (<prefix>-<sanitized_repo>-<sanitized_run_id>-<task>) constrained to [a-zA-Z0-9+=,.@-]{2,64}.
func BuildRoleSessionName(prefix, repo, runID, task string) (string, error) {
	if prefix == "" {
		prefix = DefaultSessionNamePrefix
	}

	repoNorm := strings.ReplaceAll(repo, "/", "-")
	runIDNorm := strings.ReplaceAll(runID, "/", "-")
	raw := fmt.Sprintf("%s-%s-%s-%s", prefix, repoNorm, runIDNorm, task)

	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if isAllowedSessionChar(c) {
			b.WriteByte(c)
		}
	}

	sessionName := b.String()
	if len(sessionName) > maxRoleSessionNameLen {
		sessionName = strings.TrimRight(sessionName[:maxRoleSessionNameLen], "-.")
	}

	if !roleSessionRe.MatchString(sessionName) {
		return "", fmt.Errorf("invalid RoleSessionName %q: must match %s", sessionName, roleSessionRe.String())
	}

	return sessionName, nil
}

func isAllowedSessionChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '=' || c == ',' || c == '.' || c == '@' || c == '-'
}
