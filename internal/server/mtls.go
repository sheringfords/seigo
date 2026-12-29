package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
)

var ErrMeshIdentity = errors.New("verified mesh identity required")

// TLSConfig builds a server configuration which requires a client certificate
// chained to the explicitly supplied trust pool. Identity does not confer a role.
func TLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientCAs == nil || len(clientCAs.Subjects()) == 0 {
		return nil, errors.New("server certificate and nonempty client CA pool required")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs.Clone(),
	}, nil
}

// ServerTLSConfig is TLS without client certificates: callers show a token. It needs
// TLS 1.3, where Go prefers the hybrid key exchange X25519MLKEM768: what somebody
// records today stays secret from a later quantum computer. A client that does not
// offer it gets a classical key exchange.
func ServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
}

// MeshIdentity contains authenticated attributes, never caller-supplied headers.
// Role assignment must use an operator-configured allowlist after authentication.
type MeshIdentity struct {
	Principal  string
	WorkloadID string
	SPIFFEID   string
	CommonName string
	DNSNames   []string
	NodeID     string
	UserID     string
}

// MTLSOptions explicitly enables legacy common-name-only identities.
type MTLSOptions struct {
	AllowCNOnly bool
}

// MTLSIdentity accepts only a leaf present in a successfully verified TLS chain.
// SPIFFE takes precedence over DNS. CN-only identities require explicit opt-in.
func MTLSIdentity(r *http.Request, options ...MTLSOptions) (MeshIdentity, error) {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return MeshIdentity{}, ErrMeshIdentity
	}
	leaf := r.TLS.PeerCertificates[0]
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) > 0 && bytes.Equal(leaf.Raw, chain[0].Raw) {
			verified = true
		}
	}
	if !verified {
		return MeshIdentity{}, ErrMeshIdentity
	}
	id := MeshIdentity{CommonName: leaf.Subject.CommonName, DNSNames: append([]string(nil), leaf.DNSNames...)}
	for _, uri := range leaf.URIs {
		if uri == nil || uri.Scheme != "spiffe" {
			continue
		}
		if id.SPIFFEID != "" || uri.Host == "" || uri.User != nil || uri.Port() != "" || uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" || uri.Opaque != "" {
			return MeshIdentity{}, ErrMeshIdentity
		}
		id.SPIFFEID = uri.String()
	}
	switch {
	case id.SPIFFEID != "":
		id.Principal, id.WorkloadID = id.SPIFFEID, id.SPIFFEID
	case len(id.DNSNames) > 0:
		id.Principal, id.WorkloadID = "dns:"+id.DNSNames[0], "dns:"+id.DNSNames[0]
	case id.CommonName != "" && len(options) == 1 && options[0].AllowCNOnly:
		id.Principal, id.WorkloadID = "cn:"+id.CommonName, "cn:"+id.CommonName
	default:
		return MeshIdentity{}, ErrMeshIdentity
	}
	return id, nil
}

// ListenerProvider matches net.Listen and tsnet.Server.Listen through a small
// adapter, without importing a tunnel implementation into the server package.
type ListenerProvider interface {
	Listen(network, address string) (net.Listener, error)
}

// WhoIsProvider adapts an authenticated tailnet control-plane lookup. Implementors
// must validate node/user membership; an IP address alone is not an identity.
type WhoIsProvider interface {
	WhoIs(ctx context.Context, remoteAddr string) (MeshIdentity, error)
}

func TailnetIdentity(ctx context.Context, r *http.Request, provider WhoIsProvider) (MeshIdentity, error) {
	if r == nil || provider == nil {
		return MeshIdentity{}, ErrMeshIdentity
	}
	if _, _, err := net.SplitHostPort(r.RemoteAddr); err != nil {
		return MeshIdentity{}, ErrMeshIdentity
	}
	id, err := provider.WhoIs(ctx, r.RemoteAddr)
	if err != nil || id.Principal == "" || id.WorkloadID == "" || id.NodeID == "" {
		return MeshIdentity{}, ErrMeshIdentity
	}
	return id, nil
}

// ListenMesh adds mTLS to either a normal or a tunnel-provided listener.
func ListenMesh(provider ListenerProvider, network, address string, config *tls.Config) (net.Listener, error) {
	if config == nil || config.MinVersion < tls.VersionTLS13 || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		return nil, errors.New("mesh listener requires TLS 1.3 and verified client certificates")
	}
	var listener net.Listener
	var err error
	if provider == nil {
		listener, err = net.Listen(network, address)
	} else {
		listener, err = provider.Listen(network, address)
	}
	if err != nil {
		return nil, err
	}
	return tls.NewListener(listener, config.Clone()), nil
}
