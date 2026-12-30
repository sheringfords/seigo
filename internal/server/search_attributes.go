package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// searchAttributes reads the X-Seigo-Attr-* headers of a call. The names of headers
// have no case, and some proxies drop those with an underscore, so
// X-Seigo-Attr-Customer-Id is customer_id.
func (s *Server) searchAttributes(h http.Header) (model.Attributes, error) {
	var out model.Attributes
	for header, values := range h {
		if len(header) < len(protocol.HeaderAttributePrefix) || !strings.EqualFold(header[:len(protocol.HeaderAttributePrefix)], protocol.HeaderAttributePrefix) {
			continue
		}
		name := strings.ReplaceAll(strings.ToLower(header[len(protocol.HeaderAttributePrefix):]), "-", "_")
		if _, twice := out[name]; twice || len(values) != 1 {
			return nil, fmt.Errorf("%w %.80q: it is there more than once", config.ErrAttribute, name)
		}
		a, err := s.cfg.SearchAttribute(name, values[0])
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = model.Attributes{}
		}
		out[name] = a
	}
	return out, nil
}

// readAttributes is searchAttributes for a call that may get a run. It writes the
// refusal, and nothing was stored or sent by then.
func (p *proxySurface) readAttributes() bool {
	found, err := p.s.searchAttributes(p.r.Header)
	if err != nil {
		writeJSON(p.w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidAttribute, "detail": err.Error()})
		return false
	}
	p.attributes = found
	return true
}

// runQuery reads the parameters of GET /v1/runs, without the tenant. It refuses a
// parameter that it does not know: a filter with a typing error would return
// everything.
func (s *Server) runQuery(params url.Values) (store.RunQuery, error) {
	q := store.RunQuery{Limit: store.MaxRunPage}
	for name, values := range params {
		if len(values) != 1 || values[0] == "" {
			return q, fmt.Errorf("the parameter %.80q needs one value", name)
		}
		value := values[0]
		switch name {
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || strconv.Itoa(n) != value || n < 1 || n > store.MaxRunPage {
				return q, fmt.Errorf("the limit is 1 to %d", store.MaxRunPage)
			}
			q.Limit = n
		case "cursor":
			q.Cursor = value
		case "state":
			q.State = value
		case "action":
			q.Action = value
		case "principal":
			q.Principal = value
		case "target":
			q.Target = value
		default:
			name, ok := strings.CutPrefix(name, "attr.")
			if !ok {
				return q, fmt.Errorf("there is no parameter %.80q", name)
			}
			name, bound, dotted := strings.Cut(name, ".")
			if dotted && bound == "" { // a second spelling of the plain filter
				return q, fmt.Errorf("a filter on %.80q ends with .min, .max or nothing", name)
			}
			a, err := s.cfg.SearchAttribute(name, value)
			if err != nil {
				return q, err
			}
			f := q.Attributes[name]
			switch bound {
			case "":
				f.Is = &a
			case "min":
				f.Min = &a
			case "max":
				f.Max = &a
			default:
				return q, fmt.Errorf("a filter on %.80q ends with .min, .max or nothing", name)
			}
			if q.Attributes == nil {
				q.Attributes = map[string]store.AttributeFilter{}
			}
			q.Attributes[name] = f
		}
	}
	return q, nil
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	refuse := func(err error) { writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()}) }
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		refuse(errors.New("the query string cannot be read"))
		return
	}
	q, err := s.runQuery(params)
	if err != nil {
		refuse(err)
		return
	}
	// Only runs of the operator's own tenant, unless it is a global operator. The
	// database applies the tenant, so another tenant's runs cannot take the places of
	// this one's, and no parameter or cursor chooses it.
	if !principal.Enforced || s.isGlobalOperator(principal) {
		q.AllTenants = true
	} else {
		q.Tenant = s.boundTenant(principal)
	}
	page, err := s.store.QueryRuns(r.Context(), q)
	if errors.Is(err, store.ErrRunQuery) || errors.Is(err, store.ErrRunCursor) {
		refuse(err)
		return
	}
	if err != nil {
		s.internalError(w, "list the runs", err, nil)
		return
	}
	redacted := make([]store.RunRecord, 0, len(page.Runs))
	for _, run := range page.Runs {
		if s.canAccessRun(principal, run) {
			redacted = append(redacted, redactRunRecord(run))
		}
	}
	cs, err := s.circuitStatus(r.Context())
	if err != nil {
		s.internalError(w, "count the open UNCERTAIN runs", err, nil)
		return
	}
	body := map[string]any{
		"runs":           redacted,
		"open_uncertain": cs.OpenUncertain,
		"circuit_open":   cs.Open,
	}
	if page.Next != "" {
		body["next_cursor"] = page.Next
	}
	writeJSON(w, http.StatusOK, body)
}
