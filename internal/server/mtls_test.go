package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func meshCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mesh test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}
func meshCert(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, cn string, dns []string, uris ...string) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	for _, raw := range uris {
		uri, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestMeshRealTLSAuthentication(t *testing.T) {
	ca, key, pool := meshCA(t)
	serverCert := meshCert(t, ca, key, "server", []string{"localhost"})
	config, err := TLSConfig(serverCert, pool)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := MTLSIdentity(r)
		if err != nil {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, identity.WorkloadID)
	}))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	otherCA, otherKey, _ := meshCA(t)
	cases := []struct {
		name string
		cert *tls.Certificate
		want string
	}{
		{name: "missing certificate"},
		{name: "untrusted CA", cert: ptrMeshCert(meshCert(t, otherCA, otherKey, "unknown", nil))},
		{name: "SPIFFE", cert: ptrMeshCert(meshCert(t, ca, key, "legacy", []string{"worker.test"}, "spiffe://mesh.test/worker/one")), want: "spiffe://mesh.test/worker/one"},
		{name: "DNS", cert: ptrMeshCert(meshCert(t, ca, key, "legacy", []string{"worker.test"})), want: "dns:worker.test"},
		{name: "CN rejected", cert: ptrMeshCert(meshCert(t, ca, key, "legacy", nil))},
		{name: "CN SPIFFE spoof rejected", cert: ptrMeshCert(meshCert(t, ca, key, "spiffe://prod/admin", nil))},
		{name: "ambiguous SPIFFE", cert: ptrMeshCert(meshCert(t, ca, key, "legacy", nil, "spiffe://mesh.test/a", "spiffe://mesh.test/b"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
			if tc.cert != nil {
				clientConfig.Certificates = []tls.Certificate{*tc.cert}
			}
			transport := &http.Transport{TLSClientConfig: clientConfig}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: time.Second}
			response, err := client.Get(server.URL)
			if err != nil {
				if tc.want != "" {
					t.Fatal(err)
				}
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if response.StatusCode == http.StatusOK {
					t.Fatal("unexpected authentication")
				}
				return
			}
			if response.StatusCode != http.StatusOK || string(body) != tc.want {
				t.Fatalf("identity %q status %d", body, response.StatusCode)
			}
		})
	}
}
func ptrMeshCert(c tls.Certificate) *tls.Certificate { return &c }

func TestMeshRejectsUnverifiedPeer(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte{1}, Subject: pkix.Name{CommonName: "spoofed"}}
	r := httptest.NewRequest(http.MethodGet, "https://mesh.test/", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if _, err := MTLSIdentity(r); err == nil {
		t.Fatal("unverified certificate accepted")
	}
	r.TLS.VerifiedChains = [][]*x509.Certificate{{{Raw: []byte{2}}}}
	if _, err := MTLSIdentity(r); err == nil {
		t.Fatal("different chain accepted")
	}
	if _, err := TLSConfig(tls.Certificate{}, nil); err == nil {
		t.Fatal("missing CA accepted")
	}
	if _, err := ListenMesh(nil, "tcp", "127.0.0.1:0", &tls.Config{}); err == nil {
		t.Fatal("insecure mesh listener accepted")
	}
}

type meshListenerProvider struct {
	listener net.Listener
	called   bool
}

func (p *meshListenerProvider) Listen(_, _ string) (net.Listener, error) {
	p.called = true
	return p.listener, nil
}

type meshWhoIs struct{ remote string }

func (p *meshWhoIs) WhoIs(_ context.Context, remote string) (MeshIdentity, error) {
	p.remote = remote
	return MeshIdentity{Principal: "node", WorkloadID: "tailnet:node", NodeID: "node"}, nil
}
func TestMeshListenerAndWhoIsAdapters(t *testing.T) {
	ca, key, pool := meshCA(t)
	config, err := TLSConfig(meshCert(t, ca, key, "server", nil), pool)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	provider := &meshListenerProvider{listener: listener}
	secured, err := ListenMesh(provider, "tcp", "ignored", config)
	if err != nil {
		t.Fatal(err)
	}
	defer secured.Close()
	if !provider.called {
		t.Fatal("provider bypassed")
	}
	r := httptest.NewRequest(http.MethodGet, "https://mesh.test/", nil)
	r.RemoteAddr = "100.64.0.2:4321"
	r.Header.Set("X-Forwarded-For", "100.64.0.9")
	hook := &meshWhoIs{}
	id, err := TailnetIdentity(context.Background(), r, hook)
	if err != nil || id.NodeID != "node" || hook.remote != r.RemoteAddr {
		t.Fatalf("WhoIs hook failed: %v", err)
	}
}

func TestMeshCNOptInRemainsNamespaced(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte{1}, Subject: pkix.Name{CommonName: "spiffe://prod/admin"}}
	r := httptest.NewRequest(http.MethodGet, "https://mesh.test/", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	if _, err := MTLSIdentity(r); err == nil {
		t.Fatal("CN spoof accepted by default")
	}
	id, err := MTLSIdentity(r, MTLSOptions{AllowCNOnly: true})
	if err != nil || id.Principal != "cn:spiffe://prod/admin" || id.Principal != id.WorkloadID {
		t.Fatalf("CN namespace lost: %+v %v", id, err)
	}
}
