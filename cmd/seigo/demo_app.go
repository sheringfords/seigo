package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// The demo's small production: a billing app that reads a database, and a
// payment API that counts what it was asked to do.

// demoAppCommand starts the billing app as a shadow candidate. Only the demo's
// own configuration names it.
const demoAppCommand = "__demo-app"

const demoSchema = `
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE invoices (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), amount_cents INTEGER NOT NULL);
INSERT INTO customers VALUES (1, 'Ada'), (2, 'Lin');
INSERT INTO invoices VALUES (1, 1, 10000), (2, 1, 2500), (3, 2, 7000);`

// billingApp answers GET /customers/<id> with what the customer owes.
func billingApp(db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /customers/{id}", func(w http.ResponseWriter, r *http.Request) {
		var name string
		var cents int64
		err := db.QueryRowContext(r.Context(), `SELECT c.name, COALESCE(SUM(i.amount_cents), 0) FROM customers c
			LEFT JOIN invoices i ON i.customer_id = c.id WHERE c.id = ? GROUP BY c.id`, r.PathValue("id")).Scan(&name, &cents)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, sql.ErrNoRows):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no such customer"}`))
		case err != nil:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"database"}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "owes_cents": cents, "owes": fmt.Sprintf("$%d.%02d", cents/100, cents%100)})
		}
	})
	return mux
}

// cmdDemoApp serves the app the way Seigo asks a candidate to: on the address
// in SEIGO_SHADOW_ADDR, with the changed database copy. Seigo ends it.
func cmdDemoApp([]string) int {
	db, err := sql.Open("sqlite", os.Getenv("SEIGO_SHADOW_DATABASE"))
	if err != nil {
		return fail(err)
	}
	defer db.Close()
	l, err := net.Listen("tcp", os.Getenv("SEIGO_SHADOW_ADDR"))
	if err != nil {
		return fail(err)
	}
	if file := os.Getenv("SEIGO_SHADOW_ADDR_FILE"); file != "" {
		if err := os.WriteFile(file, []byte(l.Addr().String()+"\n"), 0o600); err != nil {
			return fail(err)
		}
	}
	srv := &http.Server{Handler: billingApp(db), ReadHeaderTimeout: 10 * time.Second}
	return fail(srv.Serve(l))
}

// paymentAPI is a stand-in for Stripe's refunds. It moves nothing.
type paymentAPI struct {
	key     string
	mu      sync.Mutex
	refunds int
	refused int
}

func (p *paymentAPI) count() (refunds, refused int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refunds, p.refused
}

func (p *paymentAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Header.Get("Authorization") != "Bearer "+p.key:
		p.refused++
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid key"}}`))
	case r.Method != http.MethodPost || r.URL.Path != "/v1/refunds":
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"message":"no such route"}}`))
	default:
		p.refunds++
		_ = json.NewEncoder(w).Encode(map[string]any{"id": fmt.Sprintf("re_demo_%d", p.refunds), "object": "refund", "status": "succeeded", "amount": r.PostForm.Get("amount")})
	}
}
