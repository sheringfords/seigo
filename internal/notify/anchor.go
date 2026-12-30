package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Anchor keeps the signed epoch roots of a store where the server cannot change them
// later: an append-only file, an object store with a retention lock, or a service of
// somebody else.
type Anchor interface {
	// Name tells the anchors of a server apart. It has no secret.
	Name() string
	// Last returns the last epoch that the anchor holds, or nil. known is false
	// for an anchor that cannot be read: the server then remembers what it
	// acknowledged.
	Last(ctx context.Context) (last *proof.Checkpoint, known bool, err error)
	// Append adds the next epoch and returns nil only when it is durable. The
	// same record can come twice.
	Append(ctx context.Context, rec proof.AnchorRecord) error
}

const (
	anchorAckNamespace = "anchor_ack"
	anchorBatch        = 100
)

// PublishAnchors puts all new events into epochs, and every epoch that a does not
// have into a. It returns the last epoch. If the anchor holds another root for an
// epoch than the store, the error is proof.ErrEquivocation: one of the two was
// changed, or a backup was restored.
func PublishAnchors(ctx context.Context, be store.Backend, id *proof.Identity, a Anchor, now time.Time) (proof.Checkpoint, error) {
	scope, last, err := store.CutEpochs(ctx, be, id, now)
	if err != nil {
		return proof.Checkpoint{}, err
	}
	at := proof.Checkpoint{Scope: scope}
	held, known, err := a.Last(ctx)
	if err != nil {
		return proof.Checkpoint{}, fmt.Errorf("anchor %s: %w", a.Name(), err)
	}
	ackKey := scope + "/" + a.Name()
	if !known {
		raw, ok, err := be.GetKV(ctx, anchorAckNamespace, ackKey)
		if err != nil {
			return proof.Checkpoint{}, err
		}
		if ok {
			held = &proof.Checkpoint{}
			if err := json.Unmarshal(raw, held); err != nil {
				return proof.Checkpoint{}, err
			}
		}
	}
	if held != nil {
		if held.Scope != scope {
			return proof.Checkpoint{}, fmt.Errorf("anchor %s holds the log %s, and this store writes %s: give a new log a new place", a.Name(), held.Scope, scope)
		}
		at = *held
		same, err := store.AnchoredEpochs(ctx, be, held.Epoch-1, 1)
		if err != nil {
			return proof.Checkpoint{}, err
		}
		if len(same) == 0 || digestOf(same[0]) != held.Digest {
			return proof.Checkpoint{}, fmt.Errorf("%w: anchor %s holds epoch %d as %s, and the store does not", proof.ErrEquivocation, a.Name(), held.Epoch, held.Digest)
		}
	}
	for at.Epoch < last {
		recs, err := store.AnchoredEpochs(ctx, be, at.Epoch, anchorBatch)
		if err != nil {
			return at, err
		}
		if len(recs) == 0 {
			return at, store.ErrEpochLog
		}
		for _, rec := range recs {
			if err := a.Append(ctx, rec); err != nil {
				return at, fmt.Errorf("anchor %s, epoch %d: %w", a.Name(), rec.Root.Epoch, err)
			}
			at = proof.Checkpoint{Scope: scope, Epoch: rec.Root.Epoch, Digest: digestOf(rec)}
			if known {
				continue
			}
			err := be.UpdateKV(ctx, anchorAckNamespace, ackKey, func(cur []byte, exists bool) ([]byte, error) {
				var was proof.Checkpoint
				if exists {
					if err := json.Unmarshal(cur, &was); err != nil {
						return nil, err
					}
				}
				if was.Epoch >= at.Epoch {
					return cur, nil // another server is ahead
				}
				return json.Marshal(at)
			})
			if err != nil {
				return at, err
			}
		}
	}
	return at, nil
}

// CheckAnchor compares the store with the last epoch that a holds and changes nothing.
// It fails with store.ErrRegressed when the store does not have that epoch or its last
// event any more: commits were lost, as after a failover to a replica that was behind
// or after a backup was restored. A server that went on would send calls again whose
// record is gone. An anchor that cannot be read shows less, because what it
// acknowledged is remembered in the same store.
func CheckAnchor(ctx context.Context, be store.Backend, a Anchor) error {
	held, known, err := a.Last(ctx)
	if err != nil {
		return fmt.Errorf("anchor %s: %w", a.Name(), err)
	}
	if !known || held == nil {
		return nil
	}
	rec, scope, err := store.CheckEpoch(ctx, be, held.Epoch)
	if err != nil {
		return fmt.Errorf("anchor %s holds epoch %d of %s: %w", a.Name(), held.Epoch, held.Scope, err)
	}
	if scope != held.Scope {
		return fmt.Errorf("%w: anchor %s holds the log %s, and this store writes %s", store.ErrRegressed, a.Name(), held.Scope, scope)
	}
	if digestOf(rec) != held.Digest {
		return fmt.Errorf("%w: anchor %s holds another root of epoch %d", store.ErrRegressed, a.Name(), held.Epoch)
	}
	return nil
}

func digestOf(rec proof.AnchorRecord) string {
	d, err := rec.Root.Digest()
	if err != nil {
		return ""
	}
	return hex.EncodeToString(d)
}

// FileAnchor is an anchor log in a file of JSON lines. It only ever appends, so the
// file can have an append-only attribute or lie on write-once storage. Only that
// keeps somebody who controls the server from changing it.
type FileAnchor struct {
	Path string
	// Keys verify what is in the file already.
	Keys *proof.Keyring

	size int64 // of the file when it was verified
	last *proof.Checkpoint
}

func (f *FileAnchor) Name() string { return "file:" + filepath.Base(f.Path) }

// Last verifies the whole file, unless nothing but this FileAnchor has written to
// it since the last time.
func (f *FileAnchor) Last(context.Context) (*proof.Checkpoint, bool, error) {
	in, err := os.Open(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		if f.last != nil {
			return nil, true, fmt.Errorf("%s is gone", f.Path)
		}
		return nil, true, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return nil, true, err
	}
	if f.last != nil && info.Size() == f.size {
		return f.last, true, nil
	}
	recs, _, err := proof.ReadAnchorLog(in)
	if err != nil {
		return nil, true, err
	}
	f.size, f.last = info.Size(), nil
	if len(recs) == 0 {
		return nil, true, nil
	}
	head, err := f.Keys.AnchorHead(recs)
	if err != nil {
		return nil, true, err
	}
	f.last = &head
	return f.last, true, nil
}

// Append adds one line and syncs it. A line that a crash cut off stays, and the new
// one starts after it.
func (f *FileAnchor) Append(_ context.Context, rec proof.AnchorRecord) (err error) {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(f.Path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	info, err := out.Stat()
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if n := info.Size(); n > 0 {
		end := make([]byte, 1)
		if _, err := out.ReadAt(end, n-1); err != nil {
			return err
		}
		if end[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if _, err := out.Write(line); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if info.Size() == 0 { // the name of a new file has to last too
		if dir, err := os.Open(filepath.Dir(f.Path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	if info.Size() == f.size { // nobody else wrote in between
		f.size += int64(len(line))
		f.last = &proof.Checkpoint{Scope: rec.Root.Scope, Epoch: rec.Root.Epoch, Digest: digestOf(rec)}
	}
	return nil
}

// WebhookAnchor posts each record to one HTTPS URL. It has the rules of Callbacks:
// only public addresses, no redirects and no proxy. The receiver must keep the
// first record of each epoch, and refuse another one with the same number.
type WebhookAnchor struct {
	url  string
	send *Callbacks
}

// NewWebhookAnchor makes an anchor that signs its requests with id.
func NewWebhookAnchor(id *proof.Identity, target string, now func() time.Time) (*WebhookAnchor, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("the anchor URL must be https, without credentials and without a fragment")
	}
	allow := func(got string) error {
		if got != target {
			return errors.New("not the anchor URL")
		}
		return nil
	}
	return &WebhookAnchor{target, NewCallbacks(id, allow, now)}, nil
}

// Name has a digest of the URL, whose path can be a secret.
func (w *WebhookAnchor) Name() string {
	sum := sha256.Sum256([]byte(w.url))
	return "webhook:" + hex.EncodeToString(sum[:8])
}

func (*WebhookAnchor) Last(context.Context) (*proof.Checkpoint, bool, error) { return nil, false, nil }

func (w *WebhookAnchor) Append(ctx context.Context, rec proof.AnchorRecord) error {
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, callbackSendFor)
	defer cancel()
	return w.send.Send(ctx, w.url, fmt.Sprintf("%s/%d", rec.Root.Scope, rec.Root.Epoch), body)
}
