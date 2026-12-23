package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/server"
)

// doctorRemote prints the running server's own answer. Without one, nothing is
// known about its flags, so the profile does not hold; what the local
// seigo.yaml says is then shown to help. Exit codes: 0 fits, 1 does not.
func doctorRemote(base string, out io.Writer) int {
	fmt.Fprintf(out, "Seigo Doctor (v%s): unattended remote worker profile of %s\n", version, base)
	checks, err := fetchProfile(base)
	if err != nil {
		checks = []server.ProfileCheck{{Name: "running server", Detail: err.Error()}}
		if cfg, err := config.Load(filepath.Join(workDir(), config.DefaultConfigFile)); err == nil {
			checks = append(checks, server.ConfigProfile(cfg)...)
		}
	}
	ok := len(checks) > 0
	for _, c := range checks {
		word := "OK  "
		if !c.OK {
			word, ok = "FAIL", false
		}
		fmt.Fprintf(out, "%s  %s: %s\n", word, c.Name, c.Detail)
	}
	if !ok {
		fmt.Fprintln(out, "Overall: NOT READY for unattended agents")
		return 1
	}
	fmt.Fprintln(out, "Overall: READY")
	return 0
}

func fetchProfile(base string) ([]server.ProfileCheck, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+"/v1/remote-profile", nil)
	if err != nil {
		return nil, errors.New("invalid server URL")
	}
	if tok := os.Getenv("SEIGO_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("it cannot be reached, so its flags are unknown")
	}
	defer resp.Body.Close()
	var body struct {
		Checks []server.ProfileCheck `json:"checks"`
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("it answered with status %d; SEIGO_TOKEN must hold an operator's token", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil || len(body.Checks) == 0 {
		return nil, errors.New("it gave no profile")
	}
	return body.Checks, nil
}
