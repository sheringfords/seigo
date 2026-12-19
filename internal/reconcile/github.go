package reconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// GitHubDriver probes GitHub REST API resources (releases, tags, PRs, comments)
// to confirm whether a prior uncertain mutation already landed before retrying.
type GitHubDriver struct {
	BaseURL  string // defaults to https://api.github.com
	Repo     string // owner/repo
	Token    string
	TokenEnv string // defaults to GITHUB_TOKEN
	Kind     string // release | tag | pr | comment
	Match    string // template string (e.g. "{{.tag}}" or "{{.idempotency_key}}")
	Timeout  time.Duration
	Client   *http.Client
}

func (d *GitHubDriver) Name() string { return "github" }

func (d *GitHubDriver) token() string {
	if s := strings.TrimSpace(d.Token); s != "" {
		return s
	}
	envName := strings.TrimSpace(d.TokenEnv)
	if envName == "" {
		envName = "GITHUB_TOKEN"
	}
	return strings.TrimSpace(os.Getenv(envName))
}

func (d *GitHubDriver) baseURL() string {
	b := strings.TrimRight(strings.TrimSpace(d.BaseURL), "/")
	if b == "" {
		return "https://api.github.com"
	}
	return b
}

func (d *GitHubDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	vars := templateVars(req)
	repo, err := renderValue(strings.TrimSpace(d.Repo), vars)
	if err != nil || repo == "" {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: "invalid github repo", DurationMS: time.Since(start).Milliseconds()}
	}
	matchVal := strings.TrimSpace(d.Match)
	if matchVal == "" {
		matchVal = req.IdempotencyKey
	} else {
		matchVal, err = renderValue(matchVal, vars)
		if err != nil || matchVal == "" {
			return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("render github match: %v", err), DurationMS: time.Since(start).Milliseconds()}
		}
	}

	kind := strings.ToLower(strings.TrimSpace(d.Kind))
	if kind == "" {
		kind = "release"
	}

	var probeURL string
	switch kind {
	case "release":
		probeURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", d.baseURL(), repo, url.PathEscape(matchVal))
	case "tag":
		probeURL = fmt.Sprintf("%s/repos/%s/git/ref/tags/%s", d.baseURL(), repo, url.PathEscape(matchVal))
	case "pr":
		probeURL = fmt.Sprintf("%s/repos/%s/pulls?state=all&per_page=100", d.baseURL(), repo)
	case "comment":
		probeURL = fmt.Sprintf("%s/repos/%s/issues/comments?per_page=100", d.baseURL(), repo)
	default:
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("unsupported github kind %q", kind), DurationMS: time.Since(start).Milliseconds()}
	}

	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: err.Error(), DurationMS: time.Since(start).Milliseconds()}
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	if tok := d.token(); tok != "" {
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(httpReq)
	durMS := time.Since(start).Milliseconds()
	if err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub GET failed: %v", err), DurationMS: durMS}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	evidence := map[string]any{
		"repo":        repo,
		"kind":        kind,
		"match":       matchVal,
		"http_status": resp.StatusCode,
	}

	if kind == "release" || kind == "tag" {
		if resp.StatusCode == http.StatusOK {
			return ProbeResult{
				Verdict:    VerdictConfirmedCommitted,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GitHub %s %q exists in %s", kind, matchVal, repo),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
		if resp.StatusCode == http.StatusNotFound {
			return ProbeResult{
				Verdict:    VerdictConfirmedAbsent,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GitHub %s %q not found in %s (404)", kind, matchVal, repo),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GitHub %s probe returned HTTP %d", kind, resp.StatusCode),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	if resp.StatusCode != http.StatusOK {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub %s list returned HTTP %d", kind, resp.StatusCode), Evidence: evidence, DurationMS: durMS}
	}

	if kind == "pr" {
		var prs []struct {
			Number int    `json:"number"`
			Title  string `json:"title"`
			Head   struct {
				Ref string `json:"ref"`
			} `json:"head"`
		}
		if err := json.Unmarshal(body, &prs); err != nil {
			return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("decode PRs: %v", err), DurationMS: durMS}
		}
		for _, pr := range prs {
			if pr.Head.Ref == matchVal || strings.Contains(pr.Title, matchVal) {
				evidence["pr_number"] = pr.Number
				return ProbeResult{
					Verdict:    VerdictConfirmedCommitted,
					Driver:     d.Name(),
					Reason:     fmt.Sprintf("GitHub PR #%d matched %q in %s", pr.Number, matchVal, repo),
					Evidence:   evidence,
					DurationMS: durMS,
				}
			}
		}
		if len(prs) >= 100 {
			return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: "GitHub PR list reached 100-item page cap", Evidence: evidence, DurationMS: durMS}
		}
		return ProbeResult{Verdict: VerdictConfirmedAbsent, Driver: d.Name(), Reason: fmt.Sprintf("no GitHub PR matching %q in %s", matchVal, repo), Evidence: evidence, DurationMS: durMS}
	}

	// comment
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(body, &comments); err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("decode comments: %v", err), DurationMS: durMS}
	}
	for _, c := range comments {
		if strings.Contains(c.Body, matchVal) {
			evidence["comment_id"] = c.ID
			return ProbeResult{
				Verdict:    VerdictConfirmedCommitted,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GitHub comment %d matched %q in %s", c.ID, matchVal, repo),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
	}
	if len(comments) >= 100 {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: "GitHub comments list reached 100-item page cap", Evidence: evidence, DurationMS: durMS}
	}
	return ProbeResult{Verdict: VerdictConfirmedAbsent, Driver: d.Name(), Reason: fmt.Sprintf("no GitHub comment matching %q in %s", matchVal, repo), Evidence: evidence, DurationMS: durMS}
}
