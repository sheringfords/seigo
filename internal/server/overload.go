package server

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
)

// lane is a kind of work with slots of its own. A lane that is full never takes
// slots from another, so operators can stop and repair things while agents, slow
// targets and shadow steps use all that they have.
type lane int

const (
	// laneNone is for routes that must always answer, for those that stay open, and
	// for those that take a slot themselves once they have read the body.
	laneNone lane = iota
	// laneCaller is the control lane for operators and the data lane for agents.
	laneCaller
	laneData
	laneControl
	// laneApproval sends calls that a person decided on. A target that does not
	// answer can fill it, so it is not the control lane.
	laneApproval
	// laneCallback is for approvals by webhook. Who sends them is known only after
	// the signature is checked, so they do not share a line with operators.
	laneCallback
	laneProbe
	laneShadow
	// laneWait is for those who wait for a run. They do no work, but each holds a
	// connection.
	laneWait
)

// overload has the limits of a server.
type overload struct {
	bytes *admission.ByteBudget
	lanes map[lane]*admission.Bulkhead
}

func newOverload(l config.Overload, q config.LockQueue, maxBody int64) *overload {
	// The largest body that is allowed must fit.
	each := max(l.BytesPerCaller, maxBody)
	most := func(slots int) int { return (3*slots + 3) / 4 } // one caller leaves a quarter to the others
	slow := 10 * l.Wait
	o := &overload{
		bytes: admission.NewByteBudget(max(l.Bytes, each), each),
		lanes: map[lane]*admission.Bulkhead{
			laneData:     admission.NewBulkhead(l.Data, most(l.Data), l.Wait),
			laneControl:  admission.NewBulkhead(l.Control, l.Control, l.Wait),
			laneApproval: admission.NewBulkhead(l.Control, most(l.Control), slow),
			laneCallback: admission.NewBulkhead(l.Control, l.Control, l.Wait),
			laneProbe:    admission.NewBulkhead(l.Probe, l.Probe, slow),
			laneShadow:   admission.NewBulkhead(l.Shadow, most(l.Shadow), slow),
			laneWait:     admission.NewBulkhead(l.Waiters, most(l.Waiters), l.Wait),
		},
	}
	if q.FIFO {
		// Calls that wait for a lock keep their slot, so the line in front of the slots
		// can stand as well. The lanes of operators are never cut short.
		o.lanes[laneData].UseCoDel(q.Target, q.Interval)
	}
	return o
}

func (o *overload) load() map[string]admission.Load {
	out := map[string]admission.Load{"body_bytes": o.bytes.Load()}
	for l, name := range map[lane]string{laneData: "data", laneControl: "control", laneApproval: "approval", laneCallback: "callback", laneProbe: "probe", laneShadow: "shadow", laneWait: "wait"} {
		out[name] = o.lanes[l].Load()
	}
	return out
}

// ticket is what a request holds until it is answered.
type ticket struct {
	owner admission.Owner
	bytes *admission.Bytes
	leave func()
}

type ticketKey struct{}

// ticketFor gives r a ticket. The function returns what it holds.
func (s *Server) ticketFor(r *http.Request) (*http.Request, func()) {
	p, _ := s.authenticate(r)
	t := &ticket{owner: admission.Owner{Agent: p.Principal}} // a child shares with its parent
	if len(s.auth.PrincipalTenants) > 0 {
		t.owner.Tenant = s.boundTenant(p)
	}
	t.bytes = s.limits.bytes.Hold(t.owner)
	return r.WithContext(context.WithValue(r.Context(), ticketKey{}, t)), func() {
		t.bytes.Release()
		if t.leave != nil {
			t.leave()
		}
	}
}

func ticketOf(ctx context.Context) *ticket {
	t, _ := ctx.Value(ticketKey{}).(*ticket)
	return t
}

// enter takes a slot of a lane until the request is answered. When there is none it
// answers and returns false.
func (s *Server) enter(w http.ResponseWriter, r *http.Request, l lane) bool {
	t := ticketOf(r.Context())
	if t == nil || t.leave != nil {
		return true
	}
	leave, ok := s.limits.lanes[l].Enter(r.Context(), t.owner)
	if !ok {
		writeOverloaded(w)
		return false
	}
	t.leave = leave
	return true
}

// on registers a route with its lane.
func (s *Server) on(l lane, pattern string, h http.HandlerFunc) {
	if l == laneNone {
		s.mux.HandleFunc(pattern, h)
		return
	}
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		in := l
		p, ok := s.authenticate(r)
		if !ok && l != laneCallback { // about to be refused
			h(w, r)
			return
		}
		if l == laneCaller {
			if in = laneData; p.Role == RoleOperator {
				in = laneControl
			}
		}
		if s.enter(w, r, in) {
			h(w, r)
		}
	})
}

// errOverloaded means that a body has no room in memory now.
var errOverloaded = errors.New("the server holds too many bodies at once")

// writeOverloaded turns a request away that was not sent. Unless it repeats an
// earlier one, it did not become a run either.
func writeOverloaded(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": feedback.CodeOverloaded})
}

// smallBody is the size up to which bodies are not counted: the slots bound them.
const smallBody = 64 << 10

// readCounted reads up to most+1 bytes of what a target answered. Each part is
// counted before it is read. must is for a call that may have changed something:
// its answer is read whatever the budget says. Otherwise it can be errOverloaded.
func readCounted(ctx context.Context, body io.Reader, most int64, must bool) ([]byte, error) {
	body = io.LimitReader(body, most+1)
	t := ticketOf(ctx)
	if t == nil { // a sweep, one call at a time
		return io.ReadAll(body)
	}
	m := &metered{body: body, held: t.bytes, must: must}
	defer func() { t.bytes.Shrink(m.room) }()
	return io.ReadAll(m)
}

type metered struct {
	body io.Reader
	held *admission.Bytes
	must bool
	room int64 // counted and not read yet
}

func (m *metered) Read(p []byte) (int, error) {
	if m.room == 0 {
		if m.must {
			m.held.Must(smallBody)
		} else if !m.held.Grow(smallBody) {
			return 0, errOverloaded
		}
		m.room = smallBody
	}
	n, err := m.body.Read(p[:min(int64(len(p)), m.room)])
	m.room -= int64(n)
	return n, err
}
