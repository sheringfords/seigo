package speculate

// Safe speculation (T13, invariant I9).
//
// Speculation is disabled by default. When enabled, a draft call may run
// only a tool registered as observational after review: read_only effect,
// not single-use, never consuming an approval or a scarce resource. Every
// other draft is rejected without executing anything. Each speculative read
// is charged to a per-(tenant, session) budget.
//
// A draft result is only an observation. Consume rechecks CURRENT
// authorization through the host callback before returning a cached value,
// and an exact key match (tenant, reader, tool version, canonical arguments,
// observation version, epoch) is required: a final call whose arguments
// differ never reuses or adapts a draft.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/protocol"
)

var (
	ErrSpeculationDisabled = errors.New("speculate: speculation is disabled")
	ErrSpeculativeMutation = errors.New("speculate: tool is not registered as observational; speculative call refused")
	ErrSpeculationBudget   = errors.New("speculate: speculative read budget exhausted")
	ErrStaleAuthorization  = errors.New("speculate: current authorization denied consumption of a cached observation")
)

// ToolRegistration is the reviewed registration of a tool for speculation.
type ToolRegistration struct {
	Name          string
	SchemaVersion string
	Effect        protocol.EffectClass
	// Observational must be set by a reviewer after checking the tool's
	// implementation and every destination. HTTP GET alone is not enough.
	Observational bool
	// SingleUse marks reads with side effects (one-time links, tracking,
	// metered calls). They are never speculated.
	SingleUse bool
	// ConsumesApproval marks tools whose call consumes an approval.
	ConsumesApproval bool
}

// SpeculativeCall is one draft or final tool call.
type SpeculativeCall struct {
	Tenant             string
	Principal          string
	SessionID          string
	Epoch              uint64
	Tool               string
	Arguments          json.RawMessage
	ObservationVersion string
}

// Speculator is the speculation gate. The zero value is disabled.
type Speculator struct {
	Enabled bool
	Tools   map[string]ToolRegistration
	Cache   *Cache
	// ReadBudget bounds speculative executions per (tenant, session); 0
	// means no speculative reads at all.
	ReadBudget int
	// Authorize is the host's CURRENT authorization check, run at every
	// consumption (revocation, epoch, policy). It is required.
	Authorize func(ctx context.Context, call SpeculativeCall) error

	mu       sync.Mutex
	spent    map[string]int
	rejected int
	executed int
}

// Stats reports executed and rejected draft counts.
func (s *Speculator) Stats() (executed, rejected int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.executed, s.rejected
}

func (s *Speculator) key(call SpeculativeCall, reg ToolRegistration) (CacheKey, error) {
	args, err := canonicalArgs(call.Arguments)
	if err != nil {
		return CacheKey{}, fmt.Errorf("arguments of %q: %w", call.Tool, err)
	}
	desc, err := json.Marshal(struct {
		Tool string          `json:"tool"`
		Args json.RawMessage `json:"args"`
	}{call.Tool, args})
	if err != nil {
		return CacheKey{}, err
	}
	sum := sha256.Sum256(desc)
	return CacheKey{
		Principal: call.Principal, DescriptorHash: hex.EncodeToString(sum[:]), SessionID: call.SessionID, Epoch: call.Epoch,
		Tenant: call.Tenant, ReaderScope: call.Principal, ToolVersion: reg.Name + "@" + reg.SchemaVersion,
		ObservationVersion: call.ObservationVersion,
	}, nil
}

// canonicalArgs sorts the members and keeps every number as it is written: two
// integers that are the same float64 are still different arguments. What two
// parsers could read differently has no key.
func canonicalArgs(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	v, err := canonjson.ParseStrict(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (s *Speculator) reject(err error) error {
	s.mu.Lock()
	s.rejected++
	s.mu.Unlock()
	return err
}

// registered refuses a call to a tool that was not reviewed as observational.
func (s *Speculator) registered(call SpeculativeCall) (ToolRegistration, error) {
	reg, ok := s.Tools[call.Tool]
	if !ok || !reg.Observational || reg.Effect != protocol.EffectReadOnly || reg.SingleUse || reg.ConsumesApproval {
		return reg, s.reject(fmt.Errorf("%w: %q", ErrSpeculativeMutation, call.Tool))
	}
	return reg, nil
}

// charge takes one read from the session's budget.
func (s *Speculator) charge(call SpeculativeCall) error {
	budgetKey := call.Tenant + "\x00" + call.SessionID
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spent == nil {
		s.spent = map[string]int{}
	}
	if s.spent[budgetKey] >= s.ReadBudget {
		s.rejected++
		return ErrSpeculationBudget
	}
	s.spent[budgetKey]++
	s.executed++
	return nil
}

// Admit decides about a draft that another process will run and cache, as the
// inference adapter does with a Seigo server. That process must check the
// caller's current authority itself, both now and when the result is used.
func (s *Speculator) Admit(call SpeculativeCall) error {
	if s == nil || !s.Enabled {
		return ErrSpeculationDisabled
	}
	if _, err := s.registered(call); err != nil {
		return err
	}
	return s.charge(call)
}

// Draft runs an observational draft call through exec and caches the result.
// exec is never invoked for a refused call.
func (s *Speculator) Draft(ctx context.Context, call SpeculativeCall, exec func(context.Context) ([]byte, error)) error {
	if s == nil || !s.Enabled {
		return ErrSpeculationDisabled
	}
	reg, err := s.registered(call)
	if err != nil {
		return err
	}
	if s.Cache == nil || s.Authorize == nil {
		return s.reject(ErrSpeculationDisabled)
	}
	if err := s.Authorize(ctx, call); err != nil {
		return s.reject(err)
	}
	key, err := s.key(call, reg)
	if err != nil {
		return s.reject(err)
	}
	if err := s.charge(call); err != nil {
		return err
	}
	out, err := exec(ctx)
	if err != nil {
		return err
	}
	return s.Cache.Put(key, reg.Effect, out)
}

// Consume returns a cached observation for the final call, after rechecking
// current authorization. A miss returns (nil, false, nil): the host then
// performs the normal, fully admitted call.
func (s *Speculator) Consume(ctx context.Context, call SpeculativeCall) ([]byte, bool, error) {
	if s == nil || !s.Enabled || s.Cache == nil || s.Authorize == nil {
		return nil, false, nil
	}
	reg, ok := s.Tools[call.Tool]
	if !ok || !reg.Observational {
		return nil, false, nil
	}
	if err := s.Authorize(ctx, call); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrStaleAuthorization, err)
	}
	key, err := s.key(call, reg)
	if err != nil {
		return nil, false, nil
	}
	v, hit := s.Cache.Get(key)
	return v, hit, nil
}
