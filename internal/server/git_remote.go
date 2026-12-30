package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/shadow"
)

// The Git smart HTTP protocol (version 0) for the quarantine remote. Seigo
// writes the ref advertisements and the push reports itself, so a client sees
// the target branch and its own candidates, and nothing else. Git's own
// upload-pack and receive-pack handle the objects.

const (
	gitPrefix   = "/git/"
	uploadPack  = "git-upload-pack"
	receivePack = "git-receive-pack"

	maxPushBytes      = 512 << 20
	maxFetchRequest   = 16 << 20 // wants and haves
	maxPushCommands   = 64 << 10
	gitPerPrincipal   = 8
	gitTotal          = 64
	gitWait           = time.Minute
	maxPktPayload     = 65516
	receivePackCaps   = "report-status side-band-64k ofs-delta quiet"
	uploadPackCaps    = "multi_ack multi_ack_detailed no-done thin-pack side-band side-band-64k ofs-delta shallow deepen-since deepen-relative no-progress"
	gitAgentCap       = " agent=seigo"
	gitObjectFormatID = " object-format="
)

var gitObjectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// gitSlots limits the Git processes: per principal, so that one agent cannot
// take all of them, and in total.
type gitSlots struct {
	mu    sync.Mutex
	by    map[string]chan struct{}
	total chan struct{}
}

func newGitSlots() *gitSlots {
	return &gitSlots{by: map[string]chan struct{}{}, total: make(chan struct{}, gitTotal)}
}

func (g *gitSlots) take(ctx context.Context, principal string) (release func(), ok bool) {
	g.mu.Lock()
	own := g.by[principal]
	if own == nil {
		own = make(chan struct{}, gitPerPrincipal)
		g.by[principal] = own
	}
	g.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, gitWait)
	defer cancel()
	select {
	case own <- struct{}{}:
	case <-ctx.Done():
		return nil, false
	}
	select {
	case g.total <- struct{}{}:
		return func() { <-g.total; <-own }, true
	case <-ctx.Done():
		<-own
		return nil, false
	}
}

// gitCredentials lets a Git client send its bearer token as the password of
// HTTP basic authentication, which is what credential helpers do. The user name
// is ignored: the token alone says who the caller is.
func gitCredentials(r *http.Request) *http.Request {
	if !strings.HasPrefix(r.URL.Path, gitPrefix) {
		return r
	}
	if _, password, ok := r.BasicAuth(); ok {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+password)
	}
	return r
}

// handleGit serves /git/<app>.git.
func (s *Server) handleGit(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, msg string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8") // git shows the text
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "seigo: "+msg+"\n")
	}
	p, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="seigo", charset="UTF-8"`)
		fail(http.StatusUnauthorized, "send your Seigo token as the password, or as a bearer token")
		return
	}
	if !p.Enforced {
		fail(http.StatusForbidden, "the Git remote needs a server with authentication")
		return
	}
	app, service, found := strings.Cut(strings.TrimPrefix(r.URL.Path, gitPrefix), ".git/")
	if !found || strings.Contains(r.URL.EscapedPath(), "%") {
		fail(http.StatusNotFound, "not found")
		return
	}
	advertise := service == "info/refs" && r.Method == http.MethodGet
	if advertise {
		service = r.URL.Query().Get("service")
	} else if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-"+service+"-request" {
		fail(http.StatusNotFound, "not found")
		return
	}
	if service != uploadPack && service != receivePack {
		fail(http.StatusForbidden, "only Git's smart HTTP protocol is served")
		return
	}
	caller := s.shadowCaller(r.Context(), p)
	remote, err := s.shadow.GitRemote(r.Context(), caller, app)
	if err != nil {
		switch {
		case errors.Is(err, shadow.ErrNotFound):
			fail(http.StatusNotFound, "no such repository")
		case errors.Is(err, shadow.ErrForbidden):
			fail(http.StatusForbidden, gitMessage(err))
		default:
			fail(http.StatusInternalServerError, "the repository cannot be read")
		}
		return
	}
	release, ok := s.gitSlots.take(r.Context(), p.Principal)
	if !ok {
		w.Header().Set("Retry-After", "30")
		fail(http.StatusServiceUnavailable, "too many Git transfers; try again")
		return
	}
	defer release()
	// The server's read timeout is meant for small requests.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(shadow.PushTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(shadow.PushTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }() // the connection may serve other requests

	w.Header().Set("Cache-Control", "no-store")
	if advertise {
		w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
		_, _ = w.Write(advertisement(service, remote))
		return
	}
	limit := int64(maxFetchRequest)
	if service == receivePack {
		limit = maxPushBytes + maxPushCommands
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, limit)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			fail(http.StatusBadRequest, "the request is not valid gzip")
			return
		}
		body = &limitedReader{zr, limit}
	}
	w.Header().Set("Content-Type", "application/x-"+service+"-result")
	if service == receivePack {
		s.gitPush(w, r, caller, app, remote, body)
		return
	}
	// The whole request first: a client that is still writing does not read.
	// It counts, but gitSlots is what bounds it.
	request, err := readCounted(r.Context(), body, limit, true)
	if err != nil {
		fail(http.StatusBadRequest, "the request is incomplete or too large")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), shadow.PushTimeout)
	defer cancel()
	fetch, err := readFetch(bytes.NewReader(request), remote.Format)
	if err != nil {
		fail(http.StatusBadRequest, gitMessage(err))
		return
	}
	visible, err := reconcile.ReachableCommits(ctx, remote.Repository, remote.Head, fetch.ids())
	if err != nil {
		fail(http.StatusInternalServerError, "the repository cannot be read")
		return
	}
	if request, err = fetch.only(visible); err != nil {
		fail(http.StatusForbidden, gitMessage(err))
		return
	}
	if err := reconcile.UploadPack(ctx, remote.Repository, remote.TargetRef, bytes.NewReader(request), w); err != nil {
		fmt.Fprintf(s.warnings, "seigo: a Git fetch of %s ended early: %v\n", app, err)
	}
}

// limitedReader fails, instead of ending, after n bytes.
type limitedReader struct {
	r io.Reader
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.n -= int64(n); l.n < 0 {
		return 0, errBodyTooLarge
	}
	return n, err
}

func gitMessage(err error) string {
	msg := strings.Join(strings.Fields(proof.RedactTextSecrets(err.Error())), " ")
	return msg[:min(len(msg), 1000)]
}

func pkt(line string) string { return fmt.Sprintf("%04x%s", len(line)+4, line) }

// advertisement lists the refs that the caller may see: the target branch, and
// for a push the caller's own candidates.
func advertisement(service string, remote *shadow.Remote) []byte {
	var b bytes.Buffer
	b.WriteString(pkt("# service="+service+"\n") + "0000")
	type ref struct{ name, id string }
	refs, caps := []ref{{remote.TargetRef, remote.Head}}, receivePackCaps
	if service == uploadPack {
		refs = append([]ref{{"HEAD", remote.Head}}, refs...)
		caps = uploadPackCaps + " symref=HEAD:" + remote.TargetRef
	} else {
		for name, id := range remote.Branches {
			refs = append(refs, ref{name, id})
		}
	}
	caps = "\x00" + caps + gitObjectFormatID + remote.Format + gitAgentCap
	for _, r := range refs {
		b.WriteString(pkt(r.id + " " + r.name + caps + "\n"))
		caps = ""
	}
	b.WriteString("0000")
	return b.Bytes()
}

// readPkt reads one packet line. flush is true for the packet that ends a list.
func readPkt(r io.Reader) (line string, flush bool, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", false, err
	}
	n, err := strconv.ParseUint(string(head[:]), 16, 16)
	switch {
	case err != nil || n > 0 && n < 4:
		return "", false, errors.New("malformed packet line")
	case n == 0:
		return "", true, nil
	}
	body := make([]byte, n-4)
	_, err = io.ReadFull(r, body)
	return strings.TrimSuffix(string(body), "\n"), false, err
}

// fetchRequest is what a client asks of upload-pack, line by line. id is the
// object that a line names, if any. An empty text is a flush.
type fetchRequest []fetchLine

type fetchLine struct{ verb, id, text string }

var decimal = regexp.MustCompile(`^[0-9]{1,18}$`)

// readFetch reads a fetch request and refuses every line that this remote does
// not know. deepen-not would tell whether a hidden ref exists.
func readFetch(r io.Reader, format string) (fetchRequest, error) {
	var out fetchRequest
	malformed := errors.New("the fetch is malformed")
	size := map[string]int{"sha1": 40, "sha256": 64}[format]
	for wants, listed := 0, false; ; {
		line, flush, err := readPkt(r)
		switch {
		case err == io.EOF && (listed || len(out) == 0):
			return out, nil
		case err != nil:
			return nil, malformed
		case flush:
			out, listed = append(out, fetchLine{}), true
			continue
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch {
		case verb == "done" && arg == "" && listed:
			return append(out, fetchLine{verb: verb, text: "done"}), nil // Git reads no further
		case verb == "want" && !listed, verb == "shallow" && !listed, verb == "have" && listed:
			id, caps, hasCaps := strings.Cut(arg, " ")
			if len(id) != size || !gitObjectID.MatchString(id) || hasCaps && (verb != "want" || wants > 0) {
				return nil, malformed
			}
			text := verb + " " + id
			if verb == "want" {
				if caps, err = fetchCaps(caps, format); err != nil {
					return nil, err
				}
				text, wants = text+caps, wants+1
			}
			out = append(out, fetchLine{verb, id, text})
		case (verb == "deepen" || verb == "deepen-since") && !listed:
			if !decimal.MatchString(arg) {
				return nil, malformed
			}
			out = append(out, fetchLine{verb: verb, text: verb + " " + arg})
		default:
			return nil, fmt.Errorf("the fetch asks for %.40q, which this remote does not offer", verb)
		}
	}
}

// fetchCaps returns the capabilities of the first want for Git. It refuses a
// client that wants something else than was offered.
func fetchCaps(caps, format string) (string, error) {
	out := ""
	for _, c := range strings.Fields(caps) {
		name, value, _ := strings.Cut(c, "=")
		switch {
		case name == "agent":
			continue
		case c == "object-format="+format, value == "" && c == name && strings.Contains(" "+uploadPackCaps+" ", " "+c+" "):
			out += " " + c
		default:
			return "", fmt.Errorf("the fetch asks for %.40q, which this remote does not offer", name)
		}
	}
	return out, nil
}

func (f fetchRequest) ids() []string {
	var out []string
	for _, l := range f {
		if l.id != "" {
			out = append(out, l.id)
		}
	}
	return out
}

// only writes the request for Git. Every want has to be visible. A have or a
// shallow line that is not visible is left out, as if the object did not exist,
// because Git would acknowledge it.
func (f fetchRequest) only(visible map[string]bool) ([]byte, error) {
	var b bytes.Buffer
	for _, l := range f {
		switch {
		case l.text == "":
			b.WriteString("0000")
		case l.id == "" || visible[l.id]:
			b.WriteString(pkt(l.text + "\n"))
		case l.verb == "want":
			return nil, errors.New("the fetch wants an object that is not a commit of the target branch")
		}
	}
	return b.Bytes(), nil
}

// pushRequest is the part of a push before the pack.
type pushRequest struct {
	shallow  []string
	commands []shadow.PushCommand
}

// readPush reads the commands of a push. Without commands it is the empty
// request with which a client asks whether it may send a large one.
func readPush(r io.Reader, format string) (*pushRequest, error) {
	out := &pushRequest{}
	size, zero := 0, strings.Repeat("0", map[string]int{"sha1": 40, "sha256": 64}[format])
	for {
		line, flush, err := readPkt(r)
		if err != nil {
			return nil, errors.New("the push is malformed")
		}
		if flush {
			return out, nil
		}
		if size += len(line) + 4; size > maxPushCommands {
			return nil, errors.New("the push names too many refs")
		}
		if id, ok := strings.CutPrefix(line, "shallow "); ok && gitObjectID.MatchString(id) && len(out.commands) == 0 {
			out.shallow = append(out.shallow, line)
			continue
		}
		command, caps, hasCaps := strings.Cut(line, "\x00")
		if hasCaps != (len(out.commands) == 0) {
			return nil, errors.New("the push is malformed")
		}
		if hasCaps {
			if err := checkPushCaps(caps, format); err != nil {
				return nil, err
			}
		}
		f := strings.SplitN(command, " ", 3)
		if len(f) != 3 || len(f[0]) != len(zero) || len(f[1]) != len(zero) || !gitObjectID.MatchString(f[0]) || !gitObjectID.MatchString(f[1]) {
			return nil, errors.New("the push is malformed") // also a signed push
		}
		cmd := shadow.PushCommand{Old: f[0], New: f[1], Ref: f[2]}
		if cmd.Old == zero {
			cmd.Old = ""
		}
		if cmd.New == zero {
			cmd.New = ""
		}
		out.commands = append(out.commands, cmd)
	}
}

// checkPushCaps refuses a client that wants something else than was offered.
func checkPushCaps(caps, format string) error {
	have := map[string]bool{}
	for _, c := range strings.Fields(caps) {
		name, value, _ := strings.Cut(c, "=")
		switch {
		case name == "report-status", name == "side-band-64k", name == "ofs-delta", name == "quiet", name == "agent":
		case name == "object-format" && value == format:
		default:
			return fmt.Errorf("the push asks for %q, which this remote does not offer", name)
		}
		have[name] = true
	}
	if !have["report-status"] || !have["side-band-64k"] {
		return errors.New("this Git client is too old: it cannot show why a push is refused")
	}
	return nil
}

// gitPush takes one candidate branch into quarantine.
func (s *Server) gitPush(w http.ResponseWriter, r *http.Request, c shadow.Caller, app string, remote *shadow.Remote, body io.Reader) {
	in := bufio.NewReader(body)
	reply := func(req *pushRequest, notes []string, refusal string) {
		// A client that is still sending the pack would miss the answer.
		_, _ = io.Copy(io.Discard, in)
		_, _ = w.Write(pushReport(req, notes, refusal))
	}
	req, err := readPush(in, remote.Format)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "seigo: "+gitMessage(err)+"\n")
		return
	}
	switch len(req.commands) {
	case 0:
		return
	case 1:
	default: // for example --all, --mirror and --tags
		reply(req, nil, "push one branch at a time")
		return
	}
	cmd := req.commands[0]
	ref := cmd.Ref
	ctx, cancel := s.shadowContext(r)
	defer cancel()
	sess, err := s.shadow.Push(ctx, c, app, cmd, func(ctx context.Context, dir string, room int64) error {
		return receiveInto(ctx, dir, remote.Format, min(room, maxPushBytes), req, in)
	})
	if err != nil {
		reply(req, nil, gitMessage(err))
		return
	}
	notes := []string{"seigo: nothing was promoted: " + ref + " is in quarantine",
		"seigo: shadow session " + sess.ID,
		"seigo: candidate commit " + sess.Candidate,
		"seigo: next: seigo shadow verify " + sess.ID + ", then a steward runs: seigo shadow promote " + sess.ID}
	reply(req, notes, "")
}

// receiveInto passes the push on to Git and reads its report.
func receiveInto(ctx context.Context, dir, format string, maxBytes int64, req *pushRequest, pack io.Reader) error {
	cmd := req.commands[0]
	old := cmd.Old
	if old == "" {
		old = strings.Repeat("0", len(cmd.New))
	}
	var head strings.Builder
	for _, l := range req.shallow {
		head.WriteString(pkt(l))
	}
	head.WriteString(pkt(old + " " + cmd.New + " " + cmd.Ref + "\x00report-status" + gitObjectFormatID + format + gitAgentCap))
	head.WriteString("0000")
	var out bytes.Buffer
	runErr := reconcile.ReceivePack(ctx, dir, maxBytes, io.MultiReader(strings.NewReader(head.String()), pack), &out)
	unpacked, updated := false, false
	for {
		line, flush, err := readPkt(&out)
		if err != nil || flush {
			break
		}
		switch {
		case line == "unpack ok":
			unpacked = true
		case line == "ok "+cmd.Ref:
			updated = true
		case strings.HasPrefix(line, "ng "+cmd.Ref+" "):
			why := strings.TrimPrefix(line, "ng "+cmd.Ref+" ")
			if why == "non-fast-forward" {
				why += ": a candidate's history cannot be rewritten; push another branch name"
			}
			return errors.New("Git refused the push: " + why)
		}
	}
	if runErr != nil || !unpacked || !updated {
		return errors.New("the objects are incomplete, invalid or too large")
	}
	return nil
}

// pushReport is the answer to a push: notes for people, then the report that
// the client's exit code depends on.
func pushReport(req *pushRequest, notes []string, refusal string) []byte {
	var b, report bytes.Buffer
	for _, n := range notes {
		b.WriteString(pkt("\x02" + n + "\n"))
	}
	report.WriteString(pkt("unpack ok\n"))
	for _, c := range req.commands {
		if refusal == "" {
			report.WriteString(pkt("ok " + c.Ref + "\n"))
		} else {
			report.WriteString(pkt("ng " + c.Ref + " " + refusal + "\n"))
		}
	}
	report.WriteString("0000")
	for report.Len() > 0 {
		b.WriteString(pkt("\x01" + string(report.Next(maxPktPayload-1))))
	}
	b.WriteString("0000")
	return b.Bytes()
}
