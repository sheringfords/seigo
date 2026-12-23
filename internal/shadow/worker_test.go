package shadow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/sheringfords/seigo/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkerAdmitsOnlyFreshOrders(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &Worker{ID: "w", Authority: pub}
	k.init()
	admit := func(change func(*workOrder)) string {
		o := workOrder{Schema: orderSchema, WorkerID: "w", Nonce: randomHex(16), Expires: time.Now().UTC().Add(orderValidity)}
		change(&o)
		o.Signature = signWith(key, o.digest())
		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.admit(raw); err != nil {
			return err.Error()
		}
		return ""
	}
	if got := admit(func(*workOrder) {}); got != "" {
		t.Fatal(got)
	}
	for want, change := range map[string]func(*workOrder){
		"expired":        func(o *workOrder) { o.Expires = time.Now().UTC().Add(-time.Second) },
		"clocks":         func(o *workOrder) { o.Expires = time.Now().UTC().Add(24 * time.Hour) },
		"another worker": func(o *workOrder) { o.WorkerID = "v" },
		"malformed":      func(o *workOrder) { o.Schema = "x" },
	} {
		if got := admit(change); !strings.Contains(got, want) {
			t.Errorf("%s: %q", want, got)
		}
	}
}

// The answers are right, but the candidate is gone before the last one.
func TestReplayAnsweredBySomebodyElse(t *testing.T) {
	work, scratch := t.TempDir(), t.TempDir()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = os.WriteFile(filepath.Join(work, "stop"), nil, 0o600)
		time.Sleep(time.Second)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"a":1}`)
	}))
	defer other.Close()
	item := TrafficItem{ID: "1", Exchange: Exchange{Kind: "http", Method: "GET", Path: "/", Expect: Expect{Status: 200, ContentType: "application/json", Body: []byte(`{"a":1}`)}}}
	job := replayJob{Candidate: "c", Items: []TrafficItem{item}, Config: config.ShadowReplay{}}
	command := []string{"sh", "-c", `echo ` + strings.TrimPrefix(other.URL, "http://") + ` > "$SEIGO_SHADOW_ADDR_FILE"; while [ ! -e stop ]; do sleep 0.05; done`}
	rep, err := job.run(context.Background(), command, work, scratch, []string{"PATH=" + os.Getenv("PATH")}, io.Discard)
	if !errors.Is(err, errStopped) || rep != nil {
		t.Errorf("%+v, %v", rep, err)
	}
}
