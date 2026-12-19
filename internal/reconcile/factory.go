package reconcile

import (
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// FromConfig constructs a concrete reconciliation Driver from YAML configuration.
func FromConfig(rc *config.ReconcileConfig) (Driver, error) {
	if rc == nil {
		return nil, nil
	}
	timeout, err := rc.TimeoutDuration()
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(rc.Driver)) {
	case "http":
		return &HTTPDriver{
			URL:              rc.URL,
			Headers:          rc.Headers,
			CommittedStatus:  rc.CommittedStatus,
			AbsentStatus:     rc.AbsentStatus,
			JSONField:        rc.JSONField,
			JSONEquals:       rc.JSONEquals,
			JSONAbsentEquals: rc.JSONAbsentEquals,
			Timeout:          timeout,
		}, nil
	case "sql":
		return &SQLDriver{
			DriverName: rc.SQLDriver,
			DSN:        rc.DSN,
			Query:      rc.Query,
			Args:       rc.Args,
			Timeout:    timeout,
		}, nil
	case "postgres":
		return &PostgresDriver{
			DSN:     rc.DSN,
			Query:   rc.Query,
			Args:    rc.Args,
			Timeout: timeout,
		}, nil
	case "stripe":
		return &StripeDriver{
			BaseURL:     rc.BaseURL,
			APIKey:      rc.APIKey,
			APIKeyEnv:   rc.APIKeyEnv,
			Resource:    rc.Resource,
			MetadataKey: rc.MetadataKey,
			Timeout:     timeout,
		}, nil
	case "github":
		return &GitHubDriver{
			BaseURL:  rc.BaseURL,
			Repo:     rc.Repo,
			Token:    rc.Token,
			TokenEnv: rc.TokenEnv,
			Kind:     rc.Kind,
			Match:    rc.Match,
			Timeout:  timeout,
		}, nil
	case "cmd":
		return &CmdDriver{
			Command:        rc.ProbeCmd,
			AbsentExitCode: rc.AbsentExitCode,
			Timeout:        timeout,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported reconcile driver %q", rc.Driver)
	}
}
