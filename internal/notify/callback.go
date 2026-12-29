package notify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
)

// callbackDomain keeps a signature of a callback from being one of anything else.
const callbackDomain = "seigo.callback.v1\x00"

var (
	// ErrNotPublic means that a callback would go to an address inside of a network.
	ErrNotPublic = errors.New("the callback host has an address that is not public")

	errCallbackFailed   = errors.New("callback failed or outcome unknown")
	errCallbackRedirect = errors.New("the callback URL answered with a redirect, which is not followed")
	errCallbackRefused  = errors.New("the callback URL did not answer with a 2xx status")
)

// Callbacks sends signed callbacks to URLs that callers named. Unlike Webhook it does
// not trust the destination: the operator allowed the URL, but its name can point
// anywhere when the callback is sent.
type Callbacks struct {
	identity *proof.Identity
	allow    func(url string) error
	now      func() time.Time
	client   *http.Client
	tls      *tls.Config

	trusted netip.AddrPort // of a test server; see TrustForTest
}

// NewCallbacks makes a sender that signs with id. allow is asked before each attempt,
// so a URL that the operator has taken from the list gets nothing more.
func NewCallbacks(id *proof.Identity, allow func(url string) error, now func() time.Time) *Callbacks {
	c := &Callbacks{identity: id, allow: allow, now: now, tls: &tls.Config{MinVersion: tls.VersionTLS12}}
	dialer := &net.Dialer{Timeout: callbackSendFor, KeepAlive: -1, Control: c.control}
	c.client = &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil, // it would dial for us, past the guard
			DialContext:            dialer.DialContext,
			TLSClientConfig:        c.tls,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// control looks at each address right before the connection to it is made, after the
// name was resolved. So no answer of a name server can change in between.
func (c *Callbacks) control(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrNotPublic
	}
	if c.trusted.IsValid() && to == c.trusted {
		return nil
	}
	if !publicAddress(to.Addr()) {
		return ErrNotPublic
	}
	return nil
}

// notPublic are the ranges of the IANA registries of special addresses that the
// methods of netip.Addr do not cover, and those that carry an IPv4 address inside.
var notPublic = func() (out []netip.Prefix) {
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func publicAddress(ip netip.Addr) bool {
	if ip = ip.Unmap().WithZone(""); !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false // loopback, link-local, multicast, unspecified, broadcast, RFC 1918, fc00::/7
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Send makes one attempt. id and body are the same in each of them. An error never
// has the URL, because a path can have a secret.
func (c *Callbacks) Send(ctx context.Context, url, id string, body []byte) error {
	if err := c.allow(url); err != nil {
		return errUndeliverable{err}
	}
	signature, err := SignCallback(c.identity, body, c.now())
	if err != nil {
		return errUndeliverable{err}
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return errUndeliverable{errors.New("the callback URL cannot be used")}
	}
	r.GetBody = nil // so that net/http never sends it twice by itself
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "seigo")
	r.Header.Set(protocol.HeaderCallbackKey, id)
	r.Header.Set(protocol.HeaderCallbackSignature, signature)
	resp, err := c.client.Do(r)
	if errors.Is(err, ErrNotPublic) {
		return ErrNotPublic
	}
	if err != nil {
		return errCallbackFailed
	}
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return errCallbackRedirect
	}
	return errCallbackRefused
}

// SignCallback signs body for protocol.HeaderCallbackSignature, which looks like
//
//	t=1767225600,kid=<key ID>,ed25519=<base64 of 64 bytes>
//
// The signature is over "seigo.callback.v1", a zero byte, the time in Unix seconds, a
// dot and the body as it is sent.
func SignCallback(id *proof.Identity, body []byte, now time.Time) (string, error) {
	if proof.Ed25519Public(id.Key()) == nil || len(body) > MaxWebhookBody {
		return "", ErrSignature
	}
	t := strconv.FormatInt(now.Unix(), 10)
	sig, err := id.Sign(callbackInput(t, body))
	if err != nil {
		return "", err
	}
	return "t=" + t + ",kid=" + id.KeyID + ",ed25519=" + base64.StdEncoding.EncodeToString(sig), nil
}

func callbackInput(t string, body []byte) []byte {
	return append([]byte(callbackDomain+t+"."), body...)
}

// VerifyCallbackSignature is what a receiver does with the signature. key is the
// public key of the server, and window how old a callback may be.
func VerifyCallbackSignature(key ed25519.PublicKey, signature string, body []byte, now time.Time, window time.Duration) error {
	t, rest, _ := strings.Cut(signature, ",kid=")
	kid, sig, ok := strings.Cut(rest, ",ed25519=")
	t, timed := strings.CutPrefix(t, "t=")
	at, err := strconv.ParseInt(t, 10, 64)
	raw, err2 := base64.StdEncoding.Strict().DecodeString(sig)
	if !ok || !timed || err != nil || err2 != nil || len(key) != ed25519.PublicKeySize || kid != proof.KeyIDFor(key) {
		return ErrSignature
	}
	if age := now.Sub(time.Unix(at, 0)); age > window || age < -window {
		return fmt.Errorf("%w: it is too old or from the future", ErrSignature)
	}
	if !ed25519.Verify(key, callbackInput(t, body), raw) {
		return ErrSignature
	}
	return nil
}

// TrustForTest lets callbacks go to one server of a test, whose address is not public.
// Every other address is judged as always. It panics in a program that is no test.
func (c *Callbacks) TrustForTest(address string, roots *x509.CertPool) {
	mustBeATest()
	c.trusted = netip.MustParseAddrPort(address)
	c.tls.RootCAs = roots
}
