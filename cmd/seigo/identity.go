package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/sheringfords/seigo/internal/capped"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

const (
	passphraseFileEnv = "SEIGO_KEY_PASSPHRASE_FILE"
	signerCommandEnv  = "SEIGO_SIGNER_COMMAND"
)

// openIdentity returns the identity that signs for a state directory. The operator
// chooses in the environment whether its key is in the clear, under a passphrase or
// behind a program.
func openIdentity(stateDir string) (*proof.Identity, bool, error) {
	signer, err := signerFromEnv()
	if err != nil {
		return nil, false, err
	}
	passphrase, err := readPassphrase(os.Getenv(passphraseFileEnv))
	if err != nil {
		return nil, false, err
	}
	if signer != nil && passphrase != nil {
		return nil, false, fmt.Errorf("set %s or %s, not both", signerCommandEnv, passphraseFileEnv)
	}
	return proof.OpenIdentity(stateDir, passphrase, signer)
}

// readPassphrase reads a file that nobody else may read. One newline at its end is
// not part of the passphrase.
func readPassphrase(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("the passphrase file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the passphrase file %s can be read by others (mode %04o, want 0600 or 0400)", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the passphrase file: %w", err)
	}
	data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(data) == 0 {
		return nil, fmt.Errorf("the passphrase file %s is empty", path)
	}
	return data, nil
}

// commandSigner is a proof.Signer whose key a program of the operator holds, such as
// an adapter for a KMS. It starts the program for each request, with no arguments
// and no shell, and writes one JSON object to it:
//
//	{"schema":"seigo.signer.v1","op":"public-key"}
//	{"schema":"seigo.signer.v1","op":"sign","message":"<base64>"}
//
// The program answers with {"algorithm":"ed25519","public_key":"<base64>"} or
// {"signature":"<base64>"} and ends with status 0.
type commandSigner struct {
	path   string
	public []byte
}

type signerRequest struct {
	Schema  string `json:"schema"`
	Op      string `json:"op"`
	Message []byte `json:"message,omitempty"`
}

type signerAnswer struct {
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}

func signerFromEnv() (proof.Signer, error) {
	path := os.Getenv(signerCommandEnv)
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s must be the absolute path of a program, without arguments", signerCommandEnv)
	}
	s := &commandSigner{path: path}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := s.ask(ctx, signerRequest{Op: "public-key"})
	if err != nil {
		return nil, err
	}
	if a.Algorithm != proof.AlgEd25519 {
		return nil, fmt.Errorf("%w: the signer has a key of %.40q, and execution witnesses, receipts and approval tokens are Ed25519 only", proof.ErrAlgorithm, a.Algorithm)
	}
	s.public = a.PublicKey
	return s, nil
}

func (*commandSigner) Algorithm() string   { return proof.AlgEd25519 }
func (s *commandSigner) PublicKey() []byte { return s.public }

func (s *commandSigner) Sign(ctx context.Context, message []byte) ([]byte, error) {
	a, err := s.ask(ctx, signerRequest{Op: "sign", Message: message})
	return a.Signature, err
}

func (s *commandSigner) ask(ctx context.Context, q signerRequest) (signerAnswer, error) {
	var a signerAnswer
	q.Schema = "seigo.signer.v1"
	in, err := json.Marshal(q)
	if err != nil {
		return a, err
	}
	cmd := exec.CommandContext(ctx, s.path)
	cmd.WaitDelay = time.Second
	cmd.Env = config.ChildEnviron()
	cmd.Stdin = bytes.NewReader(in)
	out := capped.New(64 << 10)
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	if err := cmd.Run(); err != nil {
		return a, fmt.Errorf("the signer program %s: %w", s.path, err)
	}
	if err := json.Unmarshal([]byte(out.Text("")), &a); err != nil {
		return a, errors.New("the signer program did not answer with one JSON object")
	}
	return a, nil
}
