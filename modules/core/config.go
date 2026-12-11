package core

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/fswatch-agent/contracts"
	"gopkg.in/yaml.v3"
)

var envRefPattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// LoadConfig reads a YAML config file, merges defaults, expands ${ENV_VAR} references,
// and validates shared security invariants.
func LoadConfig(path string) (contracts.AgentConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return contracts.AgentConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	return ParseConfigYAML(raw)
}

// ParseConfigYAML parses YAML bytes onto DefaultConfig(), expands environment variables,
// and validates the resulting configuration.
func ParseConfigYAML(raw []byte) (contracts.AgentConfig, error) {
	cfg := contracts.DefaultConfig()
	expanded := expandEnvSafe(string(raw))
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return contracts.AgentConfig{}, fmt.Errorf("unmarshal yaml config: %w", err)
	}
	if strings.TrimSpace(cfg.Agent.EffectiveID()) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "unknown-host"
		}
		cfg.Agent.AgentID = "fswatch-" + host
	} else if cfg.Agent.AgentID == "" {
		cfg.Agent.AgentID = cfg.Agent.Name
	}
	if cfg.Storage.QueueCapacity > 0 && cfg.Performance.IngestQueueSize == 10000 {
		cfg.Performance.IngestQueueSize = cfg.Storage.QueueCapacity
		cfg.Performance.DBQueueSize = cfg.Storage.QueueCapacity
	}
	if cfg.Alerts.Email.From == "" && cfg.Alerts.Email.Username != "" {
		cfg.Alerts.Email.From = cfg.Alerts.Email.Username
	}
	// Sync attribution toggles with performance & session toggles cleanly.
	cfg.Performance.HashExecutables = cfg.Monitoring.Attribution.Enabled && cfg.Monitoring.Attribution.ExecutableHash
	cfg.Session.RequireStrictEvident = cfg.Monitoring.Attribution.CorrelateRemoteSessions
	if err := cfg.Validate(); err != nil {
		return contracts.AgentConfig{}, fmt.Errorf("validate config: %w", err)
	}
	return cfg, nil
}

func expandEnvSafe(input string) string {
	return envRefPattern.ReplaceAllStringFunc(input, func(match string) string {
		sub := envRefPattern.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		return os.Getenv(sub[1])
	})
}
