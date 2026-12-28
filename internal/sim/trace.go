package sim

// Traces of the multi-agent simulation, in the actions of spec/SeigoMultiAgent.tla.
// What a single run does is recorded by the database (store.WatchRuns).

// MAAction is one SeigoMultiAgent.tla action observed in a multi-agent DST
// run. Run actions carry the run's resource so a trace can be projected per
// resource (the spec models one resource).
type MAAction struct {
	Act      string `json:"a"`
	Run      string `json:"r,omitempty"`
	Resource string `json:"res,omitempty"`
	Tool     bool   `json:"tool,omitempty"`
	Epoch    uint64 `json:"epoch,omitempty"`
	From     uint64 `json:"from,omitempty"`
	Contract int    `json:"c,omitempty"`
	// Policy is the target policy revision, numbered in order of first
	// appearance (0 = no policy).
	Policy int `json:"p,omitempty"`
}

// MultiAgentTrace is an exported multi-agent action trace.
type MultiAgentTrace struct {
	Source string `json:"source"`
	// StrictEpochGuard is TRUE for traces of the deployed server, whose
	// guard kernel dispatches only the session's current epoch.
	StrictEpochGuard bool       `json:"strict_epoch_guard"`
	Seed             int64      `json:"seed"`
	Steps            int        `json:"steps"`
	Actions          []MAAction `json:"actions"`
}
