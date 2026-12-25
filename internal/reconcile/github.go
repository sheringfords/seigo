package reconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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
	repo, err := renderURL(strings.TrimSpace(d.Repo), vars)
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
		probeURL = fmt.Sprintf("%s/repos/%s/issues/comments?per_page=100&sort=created&direction=desc", d.baseURL(), repo)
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

	client := probeClient(d.Client, timeout)
	resp, err := client.Do(httpReq)
	durMS := time.Since(start).Milliseconds()
	if err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub GET failed: %v", err), DurationMS: durMS}
	}
	defer func() { _ = resp.Body.Close() }()

	const maxAnswer = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(body) > maxAnswer {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: "GitHub answer is incomplete or too large", DurationMS: durMS}
	}
	evidence := map[string]any{
		"repo":        repo,
		"kind":        kind,
		"match":       matchVal,
		"http_status": resp.StatusCode,
	}

	if kind == "release" || kind == "tag" {
		if resp.StatusCode == http.StatusOK {
			var named struct {
				Tag string `json:"tag_name"`
				Ref string `json:"ref"`
			}
			if json.Unmarshal(body, &named) != nil || kind == "release" && named.Tag != matchVal || kind == "tag" && named.Ref != "refs/tags/"+matchVal {
				return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub answered with another %s than %q", kind, matchVal), Evidence: evidence, DurationMS: durMS}
			}
			return ProbeResult{
				Verdict:    VerdictConfirmedCommitted,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GitHub %s %q exists in %s", kind, matchVal, repo),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
		if resp.StatusCode == http.StatusNotFound {
			// GitHub also answers 404 for what the token may not see.
			if !d.repoVisible(probeCtx, client, repo) {
				return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub %s %q not found, but the repository %s is not visible either", kind, matchVal, repo), Evidence: evidence, DurationMS: time.Since(start).Milliseconds()}
			}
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

	// A near miss is no match, but it is no proof of absence either.
	nearMiss := func(what string) ProbeResult {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("GitHub %s mentions %q, but not as an exact marker of this run", what, matchVal), Evidence: evidence, DurationMS: durMS}
	}
	older := func(createdAt string) bool {
		since, known := req.notBefore()
		at, err := time.Parse(time.RFC3339, createdAt)
		return known && err == nil && at.Before(since)
	}
	runBound := d.runBound(matchVal)
	near := ""

	if kind == "pr" {
		var prs []struct {
			Number int    `json:"number"`
			Title  string `json:"title"`
			At     string `json:"created_at"`
			Head   struct {
				Ref string `json:"ref"`
			} `json:"head"`
		}
		if err := json.Unmarshal(body, &prs); err != nil {
			return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("decode PRs: %v", err), DurationMS: durMS}
		}
		for _, pr := range prs {
			exact := pr.Head.Ref == matchVal || hasMarker(pr.Title, matchVal, runBound)
			if !exact || older(pr.At) {
				if exact || strings.Contains(pr.Title, matchVal) {
					near = fmt.Sprintf("PR #%d", pr.Number)
				}
				continue
			}
			evidence["pr_number"] = pr.Number
			return ProbeResult{
				Verdict:    VerdictConfirmedCommitted,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GitHub PR #%d matched %q in %s", pr.Number, matchVal, repo),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
		if near != "" {
			return nearMiss(near)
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
		At   string `json:"created_at"`
	}
	if err := json.Unmarshal(body, &comments); err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: fmt.Sprintf("decode comments: %v", err), DurationMS: durMS}
	}
	for _, c := range comments {
		exact := hasMarker(c.Body, matchVal, runBound)
		if !exact || older(c.At) {
			if strings.Contains(c.Body, matchVal) {
				near = fmt.Sprintf("comment %d", c.ID)
			}
			continue
		}
		evidence["comment_id"] = c.ID
		return ProbeResult{
			Verdict:    VerdictConfirmedCommitted,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GitHub comment %d matched %q in %s", c.ID, matchVal, repo),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	if near != "" {
		return nearMiss(near)
	}
	if len(comments) >= 100 {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: "GitHub comments list reached 100-item page cap", Evidence: evidence, DurationMS: durMS}
	}
	return ProbeResult{Verdict: VerdictConfirmedAbsent, Driver: d.Name(), Reason: fmt.Sprintf("no GitHub comment matching %q in %s", matchVal, repo), Evidence: evidence, DurationMS: durMS}
}

func (d *GitHubDriver) repoVisible(ctx context.Context, client *http.Client, repo string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL()+"/repos/"+repo, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := d.token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

var runBoundTemplate = regexp.MustCompile(`\{\{\s*\.(idempotency_key|run_id)\s*\}\}`)

// runBound reports whether the marker names this run alone. Only such a marker
// is searched for inside a text: a tag such as v1.2 also appears in "Revert
// v1.2", and a short key may appear anywhere.
func (d *GitHubDriver) runBound(marker string) bool {
	return len(marker) >= 12 && (strings.TrimSpace(d.Match) == "" || runBoundTemplate.MatchString(d.Match))
}

// hasMarker reports whether marker is the whole text or a whole line of it or,
// if it is bound to the run, a token of it.
func hasMarker(text, marker string, runBound bool) bool {
	for line := range strings.Lines(text) {
		if strings.TrimSpace(line) == marker {
			return true
		}
	}
	if !runBound {
		return false
	}
	for from := 0; ; {
		i := strings.Index(text[from:], marker)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(marker)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (start == 0 || !continuesToken(before)) && (end == len(text) || !continuesToken(after)) {
			return true
		}
		from = start + 1
	}
}

// continuesToken reports whether r next to a marker makes it part of a longer
// name: v1.2 is not v1.20, v1.2.1 or v1.2-rc1.
func continuesToken(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_-.:/@+#~%=", r) || r == utf8.RuneError
}
