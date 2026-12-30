package protocol

import "strings"

// Every error answer of Seigo's HTTP API is a problem (RFC 9457): type, title, status
// and detail, and these members of Seigo's own:
//
//	code       the stable name of the error. type is made of it, except for a few
//	           types that were there first.
//	outcome    what is known about the effect that the request asked for.
//	retryable  whether the same request may be sent again. Seigo does not carry it
//	           out twice.
//	error      the code or text that answers had before they were problems. New
//	           clients read code.

// ContentTypeProblem is the media type of a problem.
const ContentTypeProblem = "application/problem+json"

// Outcome says what is known about an effect. There are these six values and no
// others. They are the same in a problem, in the agent's envelope and in the SDKs.
type Outcome string

const (
	OutcomeDone             Outcome = "done"              // it happened
	OutcomeFailed           Outcome = "failed"            // it was tried and did not happen
	OutcomeRefused          Outcome = "refused"           // it was not tried, and the same request never will be
	OutcomeAwaitingApproval Outcome = "awaiting_approval" // a person decides
	OutcomeUncertain        Outcome = "uncertain"         // it may have happened
	OutcomeRetry            Outcome = "retry"             // not now: the same request may come again
)

// Outcomes are all of them.
var Outcomes = []Outcome{OutcomeDone, OutcomeFailed, OutcomeRefused, OutcomeAwaitingApproval, OutcomeUncertain, OutcomeRetry}

const problemBase = "https://seigo.dev/problems/"

// ProblemType is the type of the problem with this code. It identifies the kind of
// problem and need not lead anywhere.
func ProblemType(code string) string { return problemBase + strings.ReplaceAll(code, "_", "-") }

// ProblemTitle is the title of the problem with this code. It says no more than the
// code does, because a title is the same for every occurrence.
func ProblemTitle(code string) string {
	words := strings.ReplaceAll(code, "_", " ")
	if words == "" {
		return ""
	}
	return strings.ToUpper(words[:1]) + words[1:]
}
