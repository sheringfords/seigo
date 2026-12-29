package server

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A client of today's Go gets the hybrid key exchange from both configurations. TLS
// 1.2, which has none, is refused.
func TestTLSIsPostQuantum(t *testing.T) {
	ca, caKey, pool := meshCA(t)
	cert := meshCert(t, ca, caKey, "server", []string{"server.test"}, "spiffe://test/server")
	mutual, err := TLSConfig(cert, pool)
	if err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]*tls.Config{"tokens": ServerTLSConfig(cert), "mTLS": mutual} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			srv.TLS = config
			srv.StartTLS()
			t.Cleanup(srv.Close)
			dial := func(edit func(*tls.Config)) (tls.ConnectionState, error) {
				c := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}}
				edit(c)
				conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", srv.Listener.Addr().String(), c)
				if err != nil {
					return tls.ConnectionState{}, err
				}
				defer conn.Close()
				return conn.ConnectionState(), nil
			}
			st, err := dial(func(*tls.Config) {})
			if err != nil || st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
				t.Errorf("version %x, key exchange %v, %v", st.Version, st.CurveID, err)
			}
			st, err = dial(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} })
			if err != nil || st.CurveID != tls.X25519MLKEM768 {
				t.Errorf("only the hybrid: %v, %v", st.CurveID, err)
			}
			if _, err := dial(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }); err == nil {
				t.Error("TLS 1.2 was accepted")
			}
			// Older clients still get in, without that protection.
			st, err = dial(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
			if err != nil || st.CurveID != tls.X25519 {
				t.Errorf("a classical client: %v, %v", st.CurveID, err)
			}
		})
	}
}
