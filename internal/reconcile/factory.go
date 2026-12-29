package reconcile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// FromConfig constructs a concrete reconciliation Driver from YAML configuration.
// The driver only ever sees the inputs named in probe_inputs (Round 5 B1-C2).
func FromConfig(rc *config.ReconcileConfig) (Driver, error) {
	if err := rc.Validate(); err != nil {
		return nil, err
	}
	d, err := fromConfig(rc)
	if err != nil || d == nil {
		return d, err
	}
	primary := RestrictInputs(d, rc.ProbeInputs)
	if len(rc.Witnesses) == 0 {
		return primary, nil
	}
	all := []Driver{primary}
	for i := range rc.Witnesses {
		wd, err := FromConfig(&rc.Witnesses[i])
		if err != nil {
			return nil, fmt.Errorf("reconcile witness %d: %w", i, err)
		}
		all = append(all, wd)
	}
	return Witnesses(all...), nil
}

func fromConfig(rc *config.ReconcileConfig) (Driver, error) {
	if rc == nil {
		return nil, nil
	}
	timeout, err := rc.TimeoutDuration()
	if err != nil {
		return nil, err
	}
	dsn := rc.DSN
	if rc.DSNEnv != "" {
		if dsn = strings.TrimSpace(os.Getenv(rc.DSNEnv)); dsn == "" {
			return nil, fmt.Errorf("%s is not set: it holds the DSN of the %s probe", rc.DSNEnv, rc.Driver)
		}
	}
	switch strings.ToLower(strings.TrimSpace(rc.Driver)) {
	case "http":
		return &HTTPDriver{
			URL:              rc.URL,
			Headers:          rc.Headers,
			SecretRefs:       rc.SecretRefs,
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
			DSN:        dsn,
			Query:      rc.Query,
			Args:       rc.Args,
			Timeout:    timeout,
		}, nil
	case "postgres":
		return &PostgresDriver{
			DSN:     dsn,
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
	case "git":
		key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv(rc.SigningKeyEnv))
		if err != nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]), key) {
			return nil, fmt.Errorf("git signing_key_env must contain a base64 Ed25519 private key")
		}
		return &GitDriver{Repository: rc.Repository, BaseRef: rc.BaseRef, BaseSHA: rc.BaseSHA, Branch: rc.Branch, Command: rc.VerifyCommand, SigningKey: ed25519.PrivateKey(key), Timeout: timeout}, nil
	case "deploy":
		return &DeployDriver{URL: rc.URL, Headers: rc.Headers, Provider: rc.Provider, DeploymentID: rc.DeploymentID, RevisionID: rc.RevisionID, IDField: rc.IDField, RevisionField: rc.RevisionField, ReadyField: rc.ReadyField, ReadyValue: rc.ReadyValue, Timeout: timeout}, nil
	case "object":
		return &ObjectDriver{URL: rc.URL, Headers: rc.Headers, ExpectedETag: rc.ExpectedETag, ContentLength: rc.ContentLength, Metadata: rc.Metadata, Timeout: timeout}, nil
	case "pack":
		return packFromConfig(rc, timeout)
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
