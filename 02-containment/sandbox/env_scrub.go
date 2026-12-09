package sandbox

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	defaultSafePath      = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	defaultBrokerBaseURL = "http://10.200.1.1:8080"
	defaultAWSRegion     = "us-east-1"
)

// ErrInvalidEnvValue is returned when an environment variable value contains NUL bytes or newlines.
var ErrInvalidEnvValue = errors.New("invalid environment variable value")

var safeLocaleKeys = map[string]struct{}{
	"LANG":   {},
	"LC_ALL": {},
	"TZ":     {},
	"TERM":   {},
}

var brokerHostAllowKeys = map[string]struct{}{
	"ACTIONS_ID_TOKEN_REQUEST_URL":   {},
	"ACTIONS_ID_TOKEN_REQUEST_TOKEN": {},
	"GITHUB_REPOSITORY":              {},
	"GITHUB_RUN_ID":                  {},
	"AWS_REGION":                     {},
	"AWS_DEFAULT_REGION":             {},
	"CELLBLOCK_SCOPE_PROFILES_JSON":  {},
}

// AgentEnvConfig configures the strictly allowlisted environment for uid agent (65102).
type AgentEnvConfig struct {
	HostEnv       []string
	AgentUser     string
	ScratchDir    string
	Region        string
	BrokerBaseURL string
	AuthToken     string
	Repo          string
}

// BrokerEnvConfig configures the minimal isolated environment for uid broker (65101).
type BrokerEnvConfig struct {
	HostEnv            []string
	BrokerUser         string
	HomeDir            string
	Region             string
	AllowGitHubComment bool
}

// BuildAgentEnv constructs a strictly allowlisted environment for the sandboxed agent process.
// Ambient runner tokens, dynamic-linker hijack variables, and shell startup hooks are never forwarded.
func BuildAgentEnv(cfg AgentEnvConfig) ([]string, error) {
	if strings.TrimSpace(cfg.AuthToken) == "" {
		return nil, errors.New("AuthToken must not be empty")
	}
	if cfg.AgentUser == "" {
		cfg.AgentUser = DefaultAgentUser
	}
	if cfg.ScratchDir == "" {
		cfg.ScratchDir = defaultAgentHomeDir
	}
	if cfg.Region == "" {
		cfg.Region = defaultAWSRegion
	}
	if cfg.BrokerBaseURL == "" {
		cfg.BrokerBaseURL = defaultBrokerBaseURL
	}
	cfg.BrokerBaseURL = strings.TrimRight(cfg.BrokerBaseURL, "/")

	checks := []struct {
		key string
		val string
	}{
		{"USER", cfg.AgentUser},
		{"HOME", cfg.ScratchDir},
		{"AWS_REGION", cfg.Region},
		{"CELLBLOCK_BROKER_URL", cfg.BrokerBaseURL},
		{"AWS_CONTAINER_AUTHORIZATION_TOKEN", cfg.AuthToken},
		{"GITHUB_REPOSITORY", cfg.Repo},
	}
	for _, c := range checks {
		if err := validateEnvValue(c.key, c.val); err != nil {
			return nil, err
		}
	}

	envMap := make(map[string]string, 16)
	for _, entry := range cfg.HostEnv {
		k, v, ok := splitEnvEntry(entry)
		if !ok {
			continue
		}
		if _, allowed := safeLocaleKeys[k]; allowed && isCleanEnvValue(v) {
			envMap[k] = v
		}
	}

	envMap["PATH"] = defaultSafePath
	envMap["HOME"] = cfg.ScratchDir
	envMap["TMPDIR"] = cfg.ScratchDir
	envMap["USER"] = cfg.AgentUser
	envMap["LOGNAME"] = cfg.AgentUser
	envMap["AWS_REGION"] = cfg.Region
	envMap["AWS_DEFAULT_REGION"] = cfg.Region
	envMap["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = cfg.BrokerBaseURL + "/creds"
	envMap["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = cfg.AuthToken
	envMap["CELLBLOCK_BROKER_URL"] = cfg.BrokerBaseURL
	if cfg.Repo != "" {
		envMap["GITHUB_REPOSITORY"] = cfg.Repo
	}

	return renderSortedEnv(envMap), nil
}

// BuildBrokerEnv constructs the minimal privilege-separated environment for uid broker (65101).
// Ambient AWS static keys are never forwarded; GITHUB_TOKEN is forwarded only if AllowGitHubComment is true.
func BuildBrokerEnv(cfg BrokerEnvConfig) ([]string, error) {
	if cfg.BrokerUser == "" {
		cfg.BrokerUser = DefaultBrokerUser
	}
	if cfg.HomeDir == "" {
		cfg.HomeDir = defaultBrokerHomeDir
	}
	if cfg.Region == "" {
		cfg.Region = defaultAWSRegion
	}

	for _, c := range []struct {
		key string
		val string
	}{
		{"USER", cfg.BrokerUser},
		{"HOME", cfg.HomeDir},
		{"AWS_REGION", cfg.Region},
	} {
		if err := validateEnvValue(c.key, c.val); err != nil {
			return nil, err
		}
	}

	envMap := make(map[string]string, 16)
	for _, entry := range cfg.HostEnv {
		k, v, ok := splitEnvEntry(entry)
		if !ok || !isCleanEnvValue(v) {
			continue
		}
		if _, allowed := safeLocaleKeys[k]; allowed {
			envMap[k] = v
			continue
		}
		if _, allowed := brokerHostAllowKeys[k]; allowed {
			envMap[k] = v
			continue
		}
		if strings.HasPrefix(k, "CELLBLOCK_PROFILE_") {
			envMap[k] = v
			continue
		}
		if k == "GITHUB_TOKEN" && cfg.AllowGitHubComment {
			envMap[k] = v
		}
	}

	envMap["PATH"] = defaultSafePath
	envMap["HOME"] = cfg.HomeDir
	envMap["TMPDIR"] = cfg.HomeDir
	envMap["USER"] = cfg.BrokerUser
	envMap["LOGNAME"] = cfg.BrokerUser
	if _, ok := envMap["AWS_REGION"]; !ok {
		envMap["AWS_REGION"] = cfg.Region
	}
	if _, ok := envMap["AWS_DEFAULT_REGION"]; !ok {
		envMap["AWS_DEFAULT_REGION"] = cfg.Region
	}

	return renderSortedEnv(envMap), nil
}

func splitEnvEntry(entry string) (key, val string, ok bool) {
	idx := strings.IndexByte(entry, '=')
	if idx <= 0 {
		return "", "", false
	}
	return entry[:idx], entry[idx+1:], true
}

func isCleanEnvValue(val string) bool {
	return !strings.ContainsAny(val, "\x00\r\n")
}

func validateEnvValue(key, val string) error {
	if !isCleanEnvValue(val) {
		return fmt.Errorf("%w: %s", ErrInvalidEnvValue, key)
	}
	return nil
}

func renderSortedEnv(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out
}
