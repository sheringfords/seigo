package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigFile = "seigo.yaml"
	DefaultStateDir   = ".seigo"
	DefaultTimeout    = 60 * time.Second
)

var validActionName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// Config is the root seigo.yaml configuration.
type Config struct {
	Version int               `yaml:"version"`
	Actions map[string]Action `yaml:"actions"`
}

// Action defines a named, operator-configured consequential operation.
type Action struct {
	Description     string   `yaml:"description,omitempty"`
	Command         string   `yaml:"command"`
	VerifyCmd       string   `yaml:"verify_cmd,omitempty"`
	Timeout         string   `yaml:"timeout,omitempty"`
	VerifyTimeout   string   `yaml:"verify_timeout,omitempty"`
	RequireApproval bool     `yaml:"require_approval,omitempty"`
	RequiredInputs  []string `yaml:"required_inputs,omitempty"`
}

// RenderedCommand holds a shell command whose input placeholders reference
// environment variables rather than raw interpolated values, preventing shell
// injection regardless of input characters.
type RenderedCommand struct {
	Command string
	Env     []string
}

// TimeoutDuration parses the action's execution timeout, defaulting to 60s.
func (a Action) TimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(a.Timeout) == "" {
		return DefaultTimeout, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.Timeout))
	if err != nil {
		return 0, fmt.Errorf("invalid timeout %q: %w", a.Timeout, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("timeout must be positive, got %q", a.Timeout)
	}
	return d, nil
}

// VerifyTimeoutDuration parses the action's verify_cmd timeout, defaulting to 30s.
func (a Action) VerifyTimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(a.VerifyTimeout) == "" {
		return 30 * time.Second, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.VerifyTimeout))
	if err != nil {
		return 0, fmt.Errorf("invalid verify_timeout %q: %w", a.VerifyTimeout, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("verify_timeout must be positive, got %q", a.VerifyTimeout)
	}
	return d, nil
}

// StarterYAML returns the default seigo.yaml written by `seigo init`.
func StarterYAML() string {
	return `version: 1

# Named consequential actions governed by Seigo (Action -> Run -> Proof).
# Agents request actions by name with a stable business --key (idempotency key).
# Inputs ({{.key}}) are passed safely via environment variables, never raw shell interpolation.
actions:
  deploy.staging:
    description: "Deploy a build artifact to the staging environment"
    command: "echo \"Deploying {{.service}}@{{.version}} to staging\""
    verify_cmd: "echo \"Verified staging health for {{.service}}@{{.version}}\""
    timeout: "30s"
    require_approval: false
    required_inputs: ["service", "version"]

  deploy.production:
    description: "Deploy a verified build to production (approval required)"
    command: "echo \"Deploying {{.service}}@{{.version}} to production\""
    verify_cmd: "echo \"Verified production health for {{.service}}@{{.version}}\""
    timeout: "60s"
    require_approval: true
    required_inputs: ["service", "version"]

  migrate.database:
    description: "Apply a database migration with post-apply verification"
    command: "echo \"Applying migration {{.migration}} to {{.database}}\""
    verify_cmd: "echo \"Verified schema version {{.migration}} on {{.database}}\""
    timeout: "30s"
    require_approval: true
    required_inputs: ["database", "migration"]

  publish.package:
    description: "Publish a versioned package release (approval required)"
    command: "echo \"Publishing {{.package}}@{{.version}}\""
    verify_cmd: "echo \"Verified {{.package}}@{{.version}} in registry\""
    timeout: "60s"
    require_approval: true
    required_inputs: ["package", "version"]
`
}

// Load reads and validates an seigo.yaml file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &cfg, nil
}

// Validate checks structural and semantic invariants of seigo.yaml.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	if len(c.Actions) == 0 {
		return errors.New("at least one action must be configured")
	}
	for name, act := range c.Actions {
		if !validActionName.MatchString(name) {
			return fmt.Errorf("invalid action name %q (must match %s)", name, validActionName.String())
		}
		if strings.TrimSpace(act.Command) == "" {
			return fmt.Errorf("action %q: command is required", name)
		}
		if err := validateTemplateQuoting(act.Command); err != nil {
			return fmt.Errorf("action %q command: %w", name, err)
		}
		if _, err := act.TimeoutDuration(); err != nil {
			return fmt.Errorf("action %q: %w", name, err)
		}
		if strings.TrimSpace(act.VerifyCmd) != "" {
			if err := validateTemplateQuoting(act.VerifyCmd); err != nil {
				return fmt.Errorf("action %q verify_cmd: %w", name, err)
			}
			if _, err := act.VerifyTimeoutDuration(); err != nil {
				return fmt.Errorf("action %q: %w", name, err)
			}
		}
	}
	return nil
}

// SortedActionNames returns configured action names in deterministic order.
func (c *Config) SortedActionNames() []string {
	names := make([]string, 0, len(c.Actions))
	for name := range c.Actions {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RenderCommand safely binds inputs to environment variables (`SEIGO_INPUT_<N>`)
// and substitutes template placeholders with shell-safe variable references
// (`"${SEIGO_INPUT_<N>}"` outside quotes, `${SEIGO_INPUT_<N>}` inside double quotes).
//
// Because untrusted input values never enter the shell parser, metacharacters
// such as `;`, `|`, `&`, `$(...)`, backticks, quotes, and globs cannot execute.
func RenderCommand(tmplStr string, inputs map[string]string) (RenderedCommand, error) {
	if err := validateTemplateQuoting(tmplStr); err != nil {
		return RenderedCommand{}, err
	}
	for k, v := range inputs {
		if strings.ContainsRune(v, '\x00') {
			return RenderedCommand{}, fmt.Errorf("input %q contains forbidden null byte", k)
		}
	}

	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	unquotedRefs := make(map[string]string, len(keys))
	doubleQuotedRefs := make(map[string]string, len(keys))
	for i, k := range keys {
		envName := fmt.Sprintf("SEIGO_INPUT_%d", i)
		env = append(env, envName+"="+inputs[k])
		unquotedRefs[k] = fmt.Sprintf(`"${%s}"`, envName)
		doubleQuotedRefs[k] = fmt.Sprintf(`${%s}`, envName)
	}

	// Render token-by-token so placeholders inside double quotes expand without
	// nested quotes, while unquoted placeholders get wrapped in double quotes.
	rendered, err := renderWithQuoteAwareness(tmplStr, unquotedRefs, doubleQuotedRefs)
	if err != nil {
		return RenderedCommand{}, err
	}
	return RenderedCommand{
		Command: rendered,
		Env:     env,
	}, nil
}

// validateTemplateQuoting rejects `{{...}}` inside POSIX single quotes because
// environment variable expansion does not occur inside single quotes.
func validateTemplateQuoting(s string) error {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle && ch == '{' && i+1 < len(s) && s[i+1] == '{' {
			return errors.New("template placeholder {{...}} inside single quotes is not allowed; use double quotes or unquoted {{.key}}")
		}
	}
	return nil
}

func renderWithQuoteAwareness(tmplStr string, unquotedRefs, doubleQuotedRefs map[string]string) (string, error) {
	var out strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(tmplStr); {
		ch := tmplStr[i]
		if escaped {
			out.WriteByte(ch)
			escaped = false
			i++
			continue
		}
		if ch == '\\' && !inSingle {
			out.WriteByte(ch)
			escaped = true
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			out.WriteByte(ch)
			i++
			continue
		}
		if !inSingle && ch == '{' && i+1 < len(tmplStr) && tmplStr[i+1] == '{' {
			end := strings.Index(tmplStr[i+2:], "}}")
			if end < 0 {
				return "", errors.New("unclosed template expression '{{'")
			}
			expr := tmplStr[i : i+2+end+2]
			refs := unquotedRefs
			if inDouble {
				refs = doubleQuotedRefs
			}
			val, err := evalSingleExpr(expr, refs)
			if err != nil {
				return "", err
			}
			out.WriteString(val)
			i += 2 + end + 2
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), nil
}

func evalSingleExpr(expr string, refs map[string]string) (string, error) {
	t, err := template.New("expr").Option("missingkey=error").Parse(expr)
	if err != nil {
		return "", fmt.Errorf("parse command template %q: %w", expr, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, refs); err != nil {
		return "", fmt.Errorf("render command template %q: %w", expr, err)
	}
	return buf.String(), nil
}

// WriteStarter writes the starter seigo.yaml if it does not already exist.
// Returns (true, nil) if created, (false, nil) if already present.
func WriteStarter(dir string) (bool, error) {
	path := filepath.Join(dir, DefaultConfigFile)
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if err := os.WriteFile(path, []byte(StarterYAML()), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}
