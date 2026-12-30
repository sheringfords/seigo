package sim

import (
	"context"
	"fmt"
	"net/http"

	"github.com/sheringfords/seigo/internal/reconcile"
)

const simPackBody = 4096

// simPack asks the simulated target for the operation of a run.
var simPack = fmt.Sprintf(`
schema: seigo.probe-pack.v0
name: dst-operations
request:
  method: GET
  origin: https://dst-target.internal
  path: /v1/operations
  query: {reference: "{{.idempotency_key}}"}
correlation: {token: "{{.idempotency_key}}", pointer: /reference}
items: /data
pagination: {has_more: /has_more, link: true}
created: {pointer: /created_at, format: rfc3339}
present_when: [{pointer: /status, equals: succeeded}]
absent_when: [{pointer: /data, empty: true}]
max_body_bytes: %d
`, simPackBody)

func simPackDriver(client *http.Client, mutant string) (reconcile.Driver, error) {
	if mutant == "status_probe" {
		// It asks for a field that every answer has, and not for the operation.
		return &reconcile.HTTPDriver{URL: "https://dst-target.internal/v1/operations?reference={{.idempotency_key}}", JSONField: "has_more", JSONEquals: "false",
			AbsentStatus: []int{http.StatusNotFound}, Client: client}, nil
	}
	p, err := reconcile.ParseProbePack([]byte(simPack))
	if err != nil {
		return nil, err
	}
	d, err := reconcile.NewPackDriver(p)
	if err != nil {
		return nil, err
	}
	d.Client = client
	return d, nil
}

// soundDriver shows every verdict to the oracle.
type soundDriver struct {
	reconcile.Driver
	seen func(reconcile.ProbeRequest, reconcile.Verdict)
}

func (d soundDriver) Probe(ctx context.Context, req reconcile.ProbeRequest) reconcile.ProbeResult {
	r := d.Driver.Probe(ctx, req)
	d.seen(req, r.Verdict)
	return r
}
