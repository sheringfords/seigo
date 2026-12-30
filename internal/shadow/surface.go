package shadow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sync"
)

// Surface is the database, or another system that holds state, which the
// sessions of an app copy, change and promote. PostgreSQL and SQLite are built
// in. RegisterSurface adds others.
//
// The session, the witness, the steward, the receipt and the recovery after a
// crash are Seigo's part and the same for all. A surface makes copies, applies
// changes, and says what state it found and what state it left.
type Surface interface {
	// Place names production, without credentials. A session never goes on at
	// another place than it started at.
	Place() (string, error)
	// Clone makes a copy of production under name, which only its user can
	// open. It does not write to production. When it fails, it removes what it
	// made.
	Clone(ctx context.Context, name string) (*Copy, error)
	// Verify applies the changes to a fresh copy and checks the result. What the
	// author can fix goes into Checked.Failures. An error means that the
	// verification could not run.
	Verify(ctx context.Context, c *Copy, changes []Change) (*Checked, error)
	// Digest names all that a copy holds now, in the form of Checked.Content.
	Digest(ctx context.Context, c *Copy) (string, error)
	// Promote opens production for the promotion of one session, and keeps any
	// other promotion of that session out until Close. It changes nothing.
	Promote(ctx context.Context, session string) (SurfacePromotion, error)
	// Cleanup removes a copy. One that does not exist is no error.
	Cleanup(ctx context.Context, name string) error
}

// SurfacePromotion is production, opened for the promotion of one session.
type SurfacePromotion interface {
	// Applied reports whether production holds the session's changes. It reads
	// what Apply stored with them, so it is right after a crash too. Other
	// changes under the same session are an error.
	Applied(ctx context.Context, changesDigest string) (bool, error)
	// Apply makes the changes and stores the session with their digest, both or
	// neither. Changes that are applied already are not applied again.
	Apply(ctx context.Context, c Candidate) error
	Close()
}

// Copy is an isolated copy of production. The agent gets Driver and Address, and
// so does the verification command, in SEIGO_SHADOW_DB_DRIVER and
// SEIGO_SHADOW_DATABASE. They must not lead to production.
type Copy struct {
	Name    string
	Driver  string
	Address string

	masking *MaskingRecord // of the built-in surfaces
}

func (c *Copy) access() dbAccess { return dbAccess{Driver: c.Driver, Database: c.Address} }

// Checked is what the changes did to a copy.
type Checked struct {
	// Failures is empty if the changes may be promoted.
	Failures []string
	// Before and After name the state that decides whether the changes still fit
	// and had the same effect, such as the schema: what must be the same in
	// production as in the copy. The witness holds them.
	Before, After string
	// Content names all that the copy holds after the changes.
	Content string
	// Diff informs the steward. It may be nil.
	Diff *DatabaseDiff

	// The rest is for the second phase of the built-in PostgreSQL surface.
	schemaTx  string
	online    []OnlineIndex
	migration *MigrationTelemetry
}

// Candidate is what a steward promotes: exactly what the witness covers.
type Candidate struct {
	Session       string
	Changes       []Change
	ChangesDigest string
	// Check compares the state that Apply found, and the one that it made, with
	// the witness. Apply calls it before it commits, with both read where nobody
	// else can change them, and commits nothing if Check returns an error.
	Check func(before, after string) error
	// Slow runs work after the commit that may take hours. It keeps the claim of
	// the promotion alive, and the time of the promotion does not count.
	Slow func(ctx context.Context, work func(context.Context) error) error
}

var (
	surfacesMu sync.RWMutex
	surfaces   = map[string]func(options map[string]string) (Surface, error){}

	surfaceName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)
)

// RegisterSurface makes a surface available to apps with driver surface and
// this name. A program calls it before it starts a server, usually in init.
// open gets the options of the app's configuration. They hold no secret, but may
// name the environment variables that do. It is called for each step of a
// session, so it should be quick: a pool of connections belongs in a variable of
// its own. RegisterSurface panics if the name is invalid or taken.
func RegisterSurface(name string, open func(options map[string]string) (Surface, error)) {
	surfacesMu.Lock()
	defer surfacesMu.Unlock()
	if !surfaceName.MatchString(name) || open == nil {
		panic(fmt.Sprintf("shadow: invalid surface %q", name))
	}
	if _, taken := surfaces[name]; taken {
		panic(fmt.Sprintf("shadow: surface %q is registered twice", name))
	}
	surfaces[name] = open
}

// openSurface opens a registered surface. There is no fallback to another one.
func openSurface(name string, options map[string]string) (Surface, error) {
	surfacesMu.RLock()
	open, known := surfaces[name], slices.Sorted(maps.Keys(surfaces))
	surfacesMu.RUnlock()
	if open == nil {
		return nil, fmt.Errorf("shadow: this program has no surface %q (it has %v)", name, known)
	}
	sf, err := open(maps.Clone(options))
	if err == nil && sf == nil {
		err = errors.New("shadow: the surface did not open")
	}
	return sf, err
}

// registered puts Seigo's own checks around a surface that somebody else wrote.
type registered struct {
	Surface
	name string
}

// Place is a digest, so that nothing a surface says can end up in a record.
func (r registered) Place() (string, error) {
	place, err := r.Surface.Place()
	if err != nil {
		return "", err
	}
	if place == "" {
		return "", errors.New("shadow: the surface does not say where production is")
	}
	return digest("seigo.shadow-destination.v1", []any{"surface", r.name, place})
}

func (r registered) Clone(ctx context.Context, name string) (*Copy, error) {
	c, err := r.Surface.Clone(ctx, name)
	if err == nil && (c == nil || c.Name != name) {
		err = errors.New("shadow: the surface returned another copy than was asked for")
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (r registered) Verify(ctx context.Context, c *Copy, changes []Change) (*Checked, error) {
	got, err := r.Surface.Verify(ctx, c, slices.Clone(changes))
	if err != nil {
		return nil, err
	}
	if got == nil || len(got.Failures) == 0 && (got.Before == "" || got.After == "" || got.Content == "") {
		return nil, errors.New("shadow: the surface does not name the states that it saw, so no witness can be bound to them")
	}
	return got, nil
}

func (r registered) Promote(ctx context.Context, session string) (SurfacePromotion, error) {
	p, err := r.Surface.Promote(ctx, session)
	if err == nil && p == nil {
		err = errors.New("shadow: the surface did not open production")
	}
	if err != nil {
		return nil, err
	}
	return registeredPromotion{p}, nil
}

type registeredPromotion struct{ SurfacePromotion }

// Apply believes no success without the comparison with the witness, and
// without the record that a crash would need.
func (r registeredPromotion) Apply(ctx context.Context, c Candidate) error {
	done, err := r.Applied(ctx, c.ChangesDigest)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIncomplete, err)
	}
	checked, check := done, c.Check
	c.Changes = slices.Clone(c.Changes)
	c.Check = func(before, after string) error {
		err := check(before, after)
		checked = err == nil
		return err
	}
	if err := r.SurfacePromotion.Apply(ctx, c); err != nil {
		return err
	}
	if !checked {
		return fmt.Errorf("%w: the surface applied the changes without comparing them with the witness", ErrIncomplete)
	}
	if done, err = r.Applied(ctx, c.ChangesDigest); err != nil || !done {
		return errors.Join(fmt.Errorf("%w: the surface has no record of the changes that it applied", ErrIncomplete), err)
	}
	return nil
}
