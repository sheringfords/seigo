package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// T15: stored-request integrity at dispatch.
//
// SQLite has no page checksums by default, so a bit flip inside a run row's
// input_json is read back silently, and PostgreSQL only detects page
// corruption when data checksums are enabled. A run admitted (and possibly
// approved) for one request must never dispatch different bytes. Before any
// dispatch from stored inputs (approval, controlled retry) the admitted
// descriptor is recomputed from the stored target, method, path, query and
// body, and the stored IFC admission context, and compared with run.InputHash, which was fixed at admission and is
// carried in the signed pending/approval events. A mismatch fails closed.
//
// Scope: this detects corruption of the fields that define the effect. It
// does not detect a coordinated rewrite of both the inputs and input_hash
// (an attacker with database write access); the signed event chain is the
// control for that, and is verified on export, not on every dispatch.

const (
	problemTypeStoredRequestCorrupt = "https://seigo.dev/problems/stored-request-corrupt"
	codeStoredRequestCorrupt        = "stored_request_corrupt"
)

var errStoredRequestCorrupt = errors.New("stored request does not match its admitted descriptor (storage corruption suspected); refusing to dispatch")

// admittedInputHash is the input hash of an admitted request: the descriptor
// of its effect and, when the run stores one, the digest of the IFC context
// it was admitted under. Removing or altering the stored context therefore
// changes the hash. A run stored before contexts existed has none, and its
// hash covers the descriptor alone.
func admittedInputHash(descriptor, inputs map[string]string) (string, error) {
	in := maps.Clone(descriptor)
	if ifcCtx, ok := inputs[inputIFCContext]; ok {
		sum := sha256.Sum256([]byte(ifcCtx))
		in["ifc_context_sha256"] = hex.EncodeToString(sum[:])
	}
	return proof.HashInputs(in)
}

// restDescriptor names the effect of a REST request: target, method, path with
// canonical query, canonical body and, if the caller chose one, the connected
// account.
func restDescriptor(target, method, cleanPath, canonQuery, contentType, stripeAccount string, body []byte) map[string]string {
	if canonQuery != "" {
		cleanPath += "?" + canonQuery
	}
	d := map[string]string{"target": target, "method": method, "path": cleanPath}
	if req, err := policy.ReadRequest(contentType, "", body); err == nil && req.Form != "" {
		d["form"] = req.Form
	} else {
		canonBody, _ := identity.CanonicalArgsJSON(body)
		d["body"] = string(canonBody)
	}
	if stripeAccount != "" {
		d["stripe_account"] = stripeAccount
	}
	return d
}

// legacyInputHash reports whether run carries the hash of its whole inputs map,
// as MCP runs admitted by v0.7 and seeded rows do. That hash also covers
// _http_body, _http_path and _http_url, so it detects the same corruption.
// Those rows predate stored IFC contexts, so a run with one never qualifies.
func legacyInputHash(run store.RunRecord) bool {
	if _, ok := run.Inputs[inputIFCContext]; ok {
		return false
	}
	h, err := proof.HashInputs(run.Inputs)
	return err == nil && h == run.InputHash
}

// sameAdmittedRequest reports whether run was admitted for the effect that
// descriptor names. The IFC context may differ: a retry of one operation can
// come from another session, and the stored context stays in force. The hash
// of a legacy run does not name its effect, so its stored request is compared
// with descriptor instead.
func sameAdmittedRequest(target config.TargetConfig, run store.RunRecord, descriptor map[string]string) bool {
	if h, err := admittedInputHash(descriptor, run.Inputs); err == nil && h == run.InputHash {
		return true
	}
	if !legacyInputHash(run) {
		return false
	}
	stored, checkable, err := storedDescriptor(target, run)
	return err == nil && checkable && maps.Equal(stored, descriptor)
}

// storedDescriptor rebuilds the admission descriptor from a run's stored
// inputs, mirroring the REST and MCP admission paths. ok is false only when
// the run is not a proxy run.
func storedDescriptor(target config.TargetConfig, run store.RunRecord) (d map[string]string, ok bool, err error) {
	in := run.Inputs
	targetName := in["_seigo_target"]
	if targetName == "" {
		return nil, false, nil // not a proxy run
	}
	if in["_seigo_is_mcp"] == "true" {
		var rpc struct {
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(in["_http_body"]), &rpc); err != nil {
			return nil, true, fmt.Errorf("stored MCP body: %w", err)
		}
		if rpc.Params.Name != in["tool"] {
			return nil, true, errors.New("stored MCP tool name disagrees with body")
		}
		canonArgs := string(rpc.Params.Arguments)
		if len(rpc.Params.Arguments) > 0 {
			if jcs, err := protocol.JCS(rpc.Params.Arguments); err == nil {
				canonArgs = string(jcs)
			}
		}
		return map[string]string{"target": targetName, "tool": rpc.Params.Name, "arguments": canonArgs}, true, nil
	}
	path, ok := in["_http_path"]
	if !ok {
		// Every version that hashed the descriptor stored the path. Without it
		// only an intact whole-input hash can vouch for the run.
		return nil, true, errors.New("stored request has no path")
	}
	query := ""
	if su, err := url.Parse(in["_http_url"]); err == nil {
		query = su.RawQuery // same derivation as upstreamForRun
	}
	_, cleanPath, canonQuery, err := resolveSafeUpstreamURL(target.BaseURL, strings.TrimPrefix(path, "/"), query)
	if err != nil {
		return nil, true, err
	}
	return restDescriptor(targetName, in["_http_method"], cleanPath, canonQuery, in["_content_type"], in[inputStripeAccount], []byte(in["_http_body"])), true, nil
}

// verifyStoredRequest fails closed when a proxy run's stored request no
// longer matches its admitted descriptor.
func verifyStoredRequest(target config.TargetConfig, run store.RunRecord) error {
	descriptor, checkable, err := storedDescriptor(target, run)
	if !checkable {
		return nil
	}
	if err == nil {
		if h, herr := admittedInputHash(descriptor, run.Inputs); herr == nil && h == run.InputHash {
			return nil
		}
	}
	if legacyInputHash(run) {
		return nil
	}
	return errStoredRequestCorrupt
}
