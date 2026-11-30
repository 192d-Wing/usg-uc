package dtlssession

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
)

// testRecord builds one epoch-`epoch` handshake record from fragments.
func testRecord(epoch uint16, seq byte, fragments ...[]byte) []byte {
	var body []byte
	for _, f := range fragments {
		body = append(body, f...)
	}
	out := []byte{22, 0xfe, 0xfd, byte(epoch >> 8), byte(epoch), 0, 0, 0, 0, 0, seq, byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

// testFragment builds one handshake fragment of a 200-byte message with
// message_seq 9 (far ahead of anything a handshake under test expects).
func testFragment(msgType byte, offset int, data ...byte) []byte {
	out := []byte{msgType, 0, 0, 200, 0, 9, byte(offset >> 16), byte(offset >> 8), byte(offset), 0, byte(len(data) >> 8), byte(len(data))}
	return append(out, data...)
}

// A forged ServerKeyExchange fragment on P-256, as a whole 28-byte datagram
// with record sequence number seq.
func forgedP256KeyExchange(seq byte) []byte {
	return testRecord(0, seq, testFragment(typeServerKeyExchange, 0, 3, 0, 23))
}

// scriptConn is a PacketConn stub: ReadFrom hands out the queued datagrams,
// WriteTo records what was written.
type scriptConn struct {
	net.PacketConn
	mu      sync.Mutex
	inbound [][]byte
	written [][]byte
}

func (c *scriptConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.inbound) == 0 {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, c.inbound[0])
	c.inbound = c.inbound[1:]
	return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, nil
}

func (c *scriptConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, append([]byte(nil), p...))
	return len(p), nil
}

// RFC-014 / SEC-011: the read path is role-aware and never aborts. As client
// an out-of-profile ServerKeyExchange datagram is dropped and counted; as
// server it is none of the guard's business and passes to pion untouched.
func TestGuardReadPathDropsWithoutAborting(t *testing.T) {
	good := testRecord(0, 1, testFragment(typeServerKeyExchange, 0, 3, 0, 24, 97, 4))
	other := testRecord(0, 2, testFragment(2, 0, 1, 2, 3))
	for _, client := range []bool{true, false} {
		aborted := false
		conn := &scriptConn{inbound: [][]byte{forgedP256KeyExchange(5), good, forgedP256KeyExchange(5), other}}
		g := newGroupGuard(conn, client, func() { aborted = true })
		var got [][]byte
		buf := make([]byte, 2048)
		for {
			n, _, err := g.ReadFrom(buf)
			if err != nil {
				break
			}
			got = append(got, append([]byte(nil), buf[:n]...))
		}
		wantDelivered, wantDropped := 4, uint32(0)
		if client {
			wantDelivered, wantDropped = 2, 2
		}
		if len(got) != wantDelivered || g.dropped.Load() != wantDropped {
			t.Errorf("client=%v: delivered %d dropped %d, want %d and %d", client, len(got), g.dropped.Load(), wantDelivered, wantDropped)
		}
		if client && (string(got[0]) != string(good) || string(got[1]) != string(other)) {
			t.Errorf("client: the in-profile datagrams were not delivered unchanged")
		}
		if aborted || g.tripped.Load() {
			t.Errorf("client=%v: an inbound datagram aborted the handshake", client)
		}

		// Disarmed: nothing is inspected.
		conn.inbound = [][]byte{forgedP256KeyExchange(5)}
		g.disarm()
		if n, _, err := g.ReadFrom(buf); err != nil || n == 0 {
			t.Errorf("client=%v: disarmed guard did not pass the datagram (%d, %v)", client, n, err)
		}
	}
}

// The write path: our own out-of-profile message is withheld, the peer gets
// exactly one fatal handshake_failure alert carrying the withheld record's
// sequence number, and the handshake is aborted. Which message is checked
// depends on the role (NIST-014, RFC-014).
func TestGuardWritePathWithholdsAlertsAndAborts(t *testing.T) {
	p256SKE := forgedP256KeyExchange(77)
	sha256CV := testRecord(0, 78, testFragment(typeCertificateVerify, 0, 4, 3, 0, 96))
	p384SKE := testRecord(0, 3, testFragment(typeServerKeyExchange, 0, 3, 0, 24, 97, 4))
	sha384CV := testRecord(0, 4, testFragment(typeCertificateVerify, 0, 5, 3, 0, 96))
	cases := []struct {
		name     string
		client   bool
		datagram []byte
		withheld bool
	}{
		{"server, ServerKeyExchange on P-256", false, p256SKE, true},
		{"server, ServerKeyExchange on P-384", false, p384SKE, false},
		{"server, CertificateVerify is not ours to send", false, sha256CV, false},
		{"client, CertificateVerify with SHA-256", true, sha256CV, true},
		{"client, CertificateVerify with SHA-384", true, sha384CV, false},
		{"client, ServerKeyExchange is not ours to send", true, p256SKE, false},
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	for _, c := range cases {
		aborts := 0
		conn := &scriptConn{}
		g := newGroupGuard(conn, c.client, func() { aborts++ })
		// Twice: a retransmission is withheld too, without a second alert.
		for i := 0; i < 2; i++ {
			if n, err := g.WriteTo(c.datagram, addr); err != nil || n != len(c.datagram) {
				t.Fatalf("%s: WriteTo = %d, %v", c.name, n, err)
			}
		}
		if !c.withheld {
			if len(conn.written) != 2 || string(conn.written[0]) != string(c.datagram) || aborts != 0 || g.tripped.Load() {
				t.Errorf("%s: not passed through untouched (written %d, aborts %d)", c.name, len(conn.written), aborts)
			}
			continue
		}
		seq := c.datagram[10]
		wantAlert := []byte{21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, seq, 0, 2, 2, 40}
		if len(conn.written) != 1 || string(conn.written[0]) != string(wantAlert) {
			t.Errorf("%s: wrote %x, want one alert %x", c.name, conn.written, wantAlert)
		}
		if aborts != 1 || !g.tripped.Load() {
			t.Errorf("%s: aborts=%d tripped=%v", c.name, aborts, g.tripped.Load())
		}
		// RFC-017: once tripped nothing follows the alert, neither another
		// datagram of the same flight nor anything after disarm.
		rest := testRecord(0, 80, testFragment(14, 0))
		for _, disarm := range []bool{false, true} {
			if disarm {
				g.disarm()
			}
			if n, err := g.WriteTo(rest, addr); err != nil || n != len(rest) {
				t.Fatalf("%s: WriteTo after the trip = %d, %v", c.name, n, err)
			}
		}
		if len(conn.written) != 1 {
			t.Errorf("%s: %d datagrams on the wire after the trip, want only the alert", c.name, len(conn.written))
		}
	}
}

// The CertificateVerify scanner on shaped input (same rules as the
// ServerKeyExchange one, two-byte prefix). Nothing here may panic.
func TestCertificateVerifySchemeScanner(t *testing.T) {
	cases := []struct {
		name     string
		datagram []byte
		outside  bool
	}{
		{"ECDSA/SHA-384", testRecord(0, 0, testFragment(15, 0, 5, 3, 0, 96)), false},
		{"ECDSA/SHA-256", testRecord(0, 0, testFragment(15, 0, 4, 3, 0, 96)), true},
		{"ECDSA/SHA-512", testRecord(0, 0, testFragment(15, 0, 6, 3)), true},
		{"RSA/SHA-384", testRecord(0, 0, testFragment(15, 0, 5, 1)), true},
		{"scheme split", testRecord(0, 0, testFragment(15, 0, 5)), true},
		{"empty first fragment", testRecord(0, 0, testFragment(15, 0)), true},
		{"fragment starting inside the scheme", testRecord(0, 0, testFragment(15, 1, 3, 0)), true},
		{"later fragment", testRecord(0, 0, testFragment(15, 2, 0, 96)), false},
		{"after other messages", testRecord(0, 0, testFragment(11, 0, 4, 3), testFragment(16, 0, 4, 3), testFragment(15, 0, 4, 3)), true},
		{"other message", testRecord(0, 0, testFragment(12, 0, 4, 3, 0)), false},
		{"epoch 1", testRecord(1, 0, testFragment(15, 0, 4, 3)), false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		if got := certificateVerifyOutsideProfile(c.datagram); got != c.outside {
			t.Errorf("%s: outside=%v, want %v", c.name, got, c.outside)
		}
	}
	full := append(testRecord(0, 0, testFragment(11, 0, 9, 9), testFragment(15, 0, 5, 3)), testRecord(0, 1, testFragment(15, 0, 4, 3))...)
	for cut := 0; cut <= len(full); cut++ {
		_ = certificateVerifyOutsideProfile(full[:cut])
	}
}

// injectConn delivers one forged datagram, as if from the peer, right after
// the first genuine datagram.
type injectConn struct {
	net.PacketConn
	forged   []byte
	state    atomic.Int32 // 0: nothing read yet, 1: inject next, 2: done
	lastAddr atomic.Value
}

func (c *injectConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.state.CompareAndSwap(1, 2) {
		return copy(p, c.forged), c.lastAddr.Load().(net.Addr), nil
	}
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && c.state.CompareAndSwap(0, 1) {
		c.lastAddr.Store(addr)
	}
	return n, addr, err
}

// RFC-014 / SEC-011: one spoofed 28-byte datagram with a P-256
// "ServerKeyExchange" fragment must not end a handshake between two peers
// inside the profile, whichever role the sidecar has. As server the guard
// does not look at inbound ServerKeyExchange at all; as client it drops the
// datagram and carries on with the genuine one.
func TestDtlsSpoofedKeyExchangeDoesNotAbortHandshake(t *testing.T) {
	for _, spoofed := range []Role{RoleServer, RoleClient} {
		serverID, _ := GenerateIdentity()
		clientID, _ := GenerateIdentity()
		a, b := udpConn(t), udpConn(t)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)

		var serverConn, clientConn net.PacketConn = a, b
		// Record sequence number 0, like the reviewer's probe. A higher one
		// moves pion's own epoch-0 replay window (64 records,
		// defaultReplayProtectionWindow) past the genuine records: the
		// window is checked before any authentication and a plaintext
		// handshake record that parses is marked valid (conn.go
		// handleIncomingPacket, v3.1.16 as in v3.1.5). That is pion's
		// exposure (POA&M-335), not the guard's; with 77 the server-role
		// handshake was seen to time out.
		inject := &injectConn{forged: forgedP256KeyExchange(0)}
		if spoofed == RoleServer {
			inject.PacketConn = a
			serverConn = inject
		} else {
			inject.PacketConn = b
			clientConn = inject
		}

		type out struct {
			res *Result
			err error
		}
		sch := make(chan out, 1)
		go func() {
			r, err := Run(ctx, serverConn, b.LocalAddr(), Params{Identity: serverID, Role: RoleServer, PeerFingerprint: clientID.Fingerprint()})
			sch <- out{r, err}
		}()
		cres, cerr := Run(ctx, clientConn, a.LocalAddr(), Params{Identity: clientID, Role: RoleClient, PeerFingerprint: serverID.Fingerprint()})
		s := <-sch
		if cerr != nil || s.err != nil {
			t.Fatalf("spoofed role %d: client err %v, server err %v", spoofed, cerr, s.err)
		}
		if inject.state.Load() != 2 {
			t.Fatalf("spoofed role %d: the forged datagram was never injected", spoofed)
		}
		if string(cres.SRTPKeys) != string(s.res.SRTPKeys) || len(cres.SRTPKeys) != srtpKeyLen {
			t.Fatalf("spoofed role %d: keys differ", spoofed)
		}
		cres.Close()
		s.res.Close()
		cancel()
		a.Close()
		b.Close()
	}
}

// schemeRewriter sits under a raw pion SERVER. Outbound it rewrites the
// CertificateRequest's supported_signature_algorithms from ecdsa/sha384
// (05 03) to ecdsa/sha256 (04 03); inbound it records the scheme of every
// CertificateVerify that reaches the wire.
type schemeRewriter struct {
	net.PacketConn
	rewrote atomic.Bool
	mu      sync.Mutex
	schemes [][2]byte
	alerts  [][2]byte
}

func walkHandshake(d []byte, f func(msgType byte, offset int, fragment []byte)) {
	for len(d) >= recordHeaderLen {
		l := int(d[11])<<8 | int(d[12])
		if l > len(d)-recordHeaderLen {
			return
		}
		body := d[recordHeaderLen : recordHeaderLen+l]
		contentType, epoch := d[0], int(d[3])<<8|int(d[4])
		d = d[recordHeaderLen+l:]
		if contentType != contentTypeHandshake || epoch != 0 {
			continue
		}
		for len(body) >= handshakeHeaderLen {
			fl := uint24(body[9:12])
			if fl > len(body)-handshakeHeaderLen {
				break
			}
			f(body[0], uint24(body[6:9]), body[handshakeHeaderLen:handshakeHeaderLen+fl])
			body = body[handshakeHeaderLen+fl:]
		}
	}
}

func (p *schemeRewriter) WriteTo(b []byte, addr net.Addr) (int, error) {
	c := append([]byte(nil), b...)
	walkHandshake(c, func(msgType byte, _ int, fragment []byte) {
		if msgType != 13 {
			return
		}
		for i := 0; i+4 <= len(fragment); i++ {
			if fragment[i] == 0 && fragment[i+1] == 2 && fragment[i+2] == 5 && fragment[i+3] == 3 {
				fragment[i+2] = 4
				p.rewrote.Store(true)
				return
			}
		}
	})
	_, err := p.PacketConn.WriteTo(c, addr)
	return len(b), err
}

func (p *schemeRewriter) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := p.PacketConn.ReadFrom(b)
	if err == nil {
		p.mu.Lock()
		if n == recordHeaderLen+2 && b[0] == contentTypeAlert && b[3] == 0 && b[4] == 0 {
			p.alerts = append(p.alerts, [2]byte{b[13], b[14]})
		}
		walkHandshake(b[:n], func(msgType byte, offset int, fragment []byte) {
			if msgType == typeCertificateVerify && offset == 0 && len(fragment) >= 2 {
				p.schemes = append(p.schemes, [2]byte{fragment[0], fragment[1]})
			}
		})
		p.mu.Unlock()
	}
	return n, a, err
}

// alertInsufficientSecurity is the fatal alert pion sends when no signature
// scheme is left (RFC 5246 §7.2.2).
const alertInsufficientSecurity = 71

// NIST-014 (SC-13 / CNSA 2.0): a server that asks for ECDSA/SHA-256 only in
// its CertificateRequest must be refused by Run, at once, and no
// CertificateVerify with a hash other than SHA-384 may reach the wire. The
// peer is told with a fatal alert.
//
// pion v3.1.5 signed with the first ECDSA scheme of the CertificateRequest
// whatever Config.SignatureSchemes said, and the guard withheld the
// signature (handshake_failure). Since v3.1.16 pion filters the request by
// Config.SignatureSchemes itself and, with nothing left, refuses with a
// fatal insufficient_security alert (flight5handler.go, flight5Generate), so
// the guard's write-path check is a second line here; it is covered on its
// own by TestGuardWritePathWithholdsAlertsAndAborts.
func TestDtlsCertificateVerifySchemeEnforced(t *testing.T) {
	serverID, _ := GenerateIdentity()
	clientID, _ := GenerateIdentity()
	a, b := udpConn(t), udpConn(t)
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wire := &schemeRewriter{PacketConn: a}
	srv, err := dtls.Server(wire, b.LocalAddr(), &dtls.Config{
		Certificates:           []tls.Certificate{serverID.cert},
		CipherSuites:           []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{dtls.SRTP_AEAD_AES_256_GCM},
		SignatureSchemes:       []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384},
		ClientAuth:             dtls.RequireAnyClientCert,
		InsecureSkipVerify:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.HandshakeContext(ctx) }()

	res, err := Run(ctx, b, a.LocalAddr(), Params{Identity: clientID, Role: RoleClient, PeerFingerprint: serverID.Fingerprint()})
	if err == nil {
		res.Close()
		t.Fatal("handshake must fail when the server requests only ECDSA/SHA-256 for CertificateVerify")
	}
	if ctx.Err() != nil {
		t.Fatalf("handshake timed out instead of refusing the scheme: %v", err)
	}
	if !strings.Contains(err.Error(), "no SignatureScheme satisfy this Config") {
		t.Fatalf("refused for another reason: %v", err)
	}
	if !wire.rewrote.Load() {
		t.Fatal("the CertificateRequest was never rewritten: the test did not test anything")
	}
	// The server's handshake ends on our alert (or the deadline); either
	// way, wait for it so every datagram we sent has been seen.
	select {
	case <-srvDone:
	case <-time.After(3 * time.Second):
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	for _, scheme := range wire.schemes {
		if scheme != [2]byte{5, 3} {
			t.Fatalf("a CertificateVerify with scheme %v reached the wire", scheme)
		}
	}
	if len(wire.alerts) != 1 || wire.alerts[0] != [2]byte{alertLevelFatal, alertInsufficientSecurity} {
		t.Fatalf("the server saw alerts %v, want one fatal insufficient_security", wire.alerts)
	}
	t.Logf("correctly refused: %v", err)
}

// RFC-013 / SEC-012 (POA&M-336, closed with pion v3.1.16): a client that
// supports secp384r1 but lists another group first gets a handshake on
// secp384r1. pion v3.1.5 built its ServerKeyExchange on the client's first
// group, the guard withheld it and the client was refused. Since v3.1.16
// pion as server takes the first group of the client's list that is in
// Config.EllipticCurves (flight0handler.go selectEllipticCurve), and Run
// configures secp384r1 only. The guard still inspects the ServerKeyExchange
// pion builds: the handshake can only complete if it names secp384r1.
func TestDtlsClientListingP384SecondGetsP384(t *testing.T) {
	id, _ := GenerateIdentity()
	runErr, peerErr := outOfProfilePeerBothErrors(t, id.cert, func(c *dtls.Config) {
		c.EllipticCurves = []elliptic.Curve{elliptic.P256, elliptic.P384}
	})
	if runErr != nil {
		t.Fatalf("a client listing P-256 before P-384 was refused: %v (its handshake: %v)", runErr, peerErr)
	}
	if peerErr != nil {
		t.Fatalf("the client's handshake failed: %v", peerErr)
	}
}

// alertRecorder records the epoch-0 alerts a pion peer receives.
type alertRecorder struct {
	net.PacketConn
	mu     sync.Mutex
	alerts [][2]byte
}

func (r *alertRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := r.PacketConn.ReadFrom(b)
	if err == nil && n == recordHeaderLen+2 && b[0] == contentTypeAlert && b[3] == 0 && b[4] == 0 {
		r.mu.Lock()
		r.alerts = append(r.alerts, [2]byte{b[13], b[14]})
		r.mu.Unlock()
	}
	return n, a, err
}

// forceGuardTrip makes pion's own, in-profile message look out of profile to
// the guard by changing the prefix it expects, then runs a handshake between
// Run in role and a pion peer. Since pion v3.1.16 builds both messages from
// its Config, this is the only way to drive the guard's write path through
// Run end to end. Not parallel: it changes package state.
func forceGuardTrip(t *testing.T, role Role) (runErr, peerErr error, peerAlerts [][2]byte) {
	t.Helper()
	if role == RoleServer {
		saved := ecParamsP384
		ecParamsP384 = []byte{3, 0, 23} // genuine secp384r1 no longer matches
		t.Cleanup(func() { ecParamsP384 = saved })
	} else {
		saved := schemeP384SHA384
		schemeP384SHA384 = []byte{4, 3} // genuine ECDSA/SHA-384 no longer matches
		t.Cleanup(func() { schemeP384SHA384 = saved })
	}
	ourID, _ := GenerateIdentity()
	peerID, _ := GenerateIdentity()
	a, b := udpConn(t), udpConn(t)
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wire := &alertRecorder{PacketConn: a}
	cfg := &dtls.Config{
		Certificates:           []tls.Certificate{peerID.cert},
		CipherSuites:           []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{dtls.SRTP_AEAD_AES_256_GCM},
		SignatureSchemes:       []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384},
		EllipticCurves:         []elliptic.Curve{elliptic.P384},
		ExtendedMasterSecret:   dtls.RequireExtendedMasterSecret,
		InsecureSkipVerify:     true,
	}
	var peer *dtls.Conn
	var err error
	if role == RoleServer {
		peer, err = dtls.Client(wire, b.LocalAddr(), cfg)
	} else {
		cfg.ClientAuth = dtls.RequireAnyClientCert
		peer, err = dtls.Server(wire, b.LocalAddr(), cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerDone := make(chan error, 1)
	go func() { peerDone <- peer.HandshakeContext(ctx) }()

	res, runErr := Run(ctx, b, a.LocalAddr(), Params{Identity: ourID, Role: role, PeerFingerprint: peerID.Fingerprint()})
	if runErr == nil {
		res.Close()
		t.Fatal("Run completed a handshake although the guard should have tripped")
	}
	if ctx.Err() != nil {
		t.Fatalf("Run ended at the deadline instead of on the trip: %v", runErr)
	}
	select {
	case peerErr = <-peerDone:
	case <-time.After(3 * time.Second):
		peerErr = errPeerStillHandshaking
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	return runErr, peerErr, append([][2]byte(nil), wire.alerts...)
}

// SEC-2 (review of the pion v3.1.16 upgrade): the guard's write-path trip,
// end to end through Run, in both roles: Run refuses at once with the
// guard's error, and the peer is told with exactly one fatal
// handshake_failure, after which its handshake fails.
func TestGuardTripThroughRun(t *testing.T) {
	for _, c := range []struct {
		name string
		role Role
		want error
	}{
		{"server, ServerKeyExchange", RoleServer, errGroupOutsideProfile},
		{"client, CertificateVerify", RoleClient, errSchemeOutsideProfile},
	} {
		// A subtest each, so that each restores the prefix it changed.
		t.Run(c.name, func(t *testing.T) {
			runErr, peerErr, alerts := forceGuardTrip(t, c.role)
			if !errors.Is(runErr, c.want) {
				t.Fatalf("Run returned %v, want %v", runErr, c.want)
			}
			if peerErr == nil || errors.Is(peerErr, errPeerStillHandshaking) {
				t.Fatalf("the peer's handshake ended with %v, want a failure", peerErr)
			}
			if len(alerts) != 1 || alerts[0] != [2]byte{alertLevelFatal, alertHandshakeFailure} {
				t.Fatalf("the peer saw alerts %v, want one fatal handshake_failure", alerts)
			}
			t.Logf("Run: %v; peer: %v", runErr, peerErr)
		})
	}
}

// pionReviewedVersion is the pion/dtls release whose internals groupGuard was
// written against.
const pionReviewedVersion = "v3.1.16"

// SEC-013: groupGuard, the plaintext gate and the handshake limiter depend on
// pion internals that no API promises. This canary fails when pion changes,
// so that they are reviewed again before the upgrade ships. As of v3.1.16:
//
//   - fragment_buffer.go: a message_seq's type and length are fixed by its
//     first stored fragment and fragments that disagree are dropped; a
//     fragment that a stored one covers is dropped, one that covers stored
//     ones replaces them; the header comes from the first offset-0
//     fragment; fragments inside a record are delimited by fragment_length
//     and the scan stops at one that overruns the record; a stored fragment
//     is a slice of a copy of its whole record (prehandshake.go);
//   - flight0handler.go: as server the group is the first one of the
//     client's list that is in Config.EllipticCurves (X25519 is removed
//     from that list under FIPS mode, conn.go, as in v3.1.5);
//   - flight3handler.go: as client a ServerKeyExchange whose group the
//     ClientHello did not offer aborts the handshake with a fatal alert,
//     before anything authenticates it (the guard drops such datagrams
//     first, so it adds no abort path of its own);
//   - flight5handler.go: the CertificateVerify scheme is the first one of
//     the CertificateRequest that is also in Config.SignatureSchemes;
//   - conn.go: nothing is sent when a handshake is cancelled before it
//     completes; during the handshake a plaintext fatal alert ends it and
//     plaintext handshake records move the epoch-0 replay window
//     (POA&M-335); once it has completed, epoch-0 records other than
//     handshake are discarded (plaintextgate.go).
//
// After the review, update pionReviewedVersion.
func TestPionReassemblyAssumptions(t *testing.T) {
	// The version is read from go.mod (the test runs in the module root):
	// build info of a test binary lists no dependencies before Go 1.27.
	gomod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("cannot tell which pion/dtls this is: %v", err)
	}
	const pionPath = "github.com/pion/dtls/v3"
	version, replaced := "", false
	for _, line := range strings.Split(string(gomod), "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		switch {
		case len(fields) >= 2 && fields[0] == pionPath && fields[1] != "=>":
			version = fields[1]
		case strings.Contains(line, pionPath) && strings.Contains(line, "=>"):
			replaced = true
		}
	}
	if version == "" {
		t.Fatalf("%s is not required by go.mod", pionPath)
	}
	if version != pionReviewedVersion || replaced {
		t.Fatalf("pion/dtls is %s (replace: %v), groupGuard was reviewed against %s: re-read the files named above, then update pionReviewedVersion",
			version, replaced, pionReviewedVersion)
	}

	// Behaviour, seen from outside: a pion server answers a ClientHello
	// (with a HelloVerifyRequest) only once it has reassembled it, so each
	// case below shows which fragments it kept.
	hello := capturedClientHello(t)
	body := hello[recordHeaderLen+handshakeHeaderLen:]
	fragment := func(msgType byte, offset int, data []byte) []byte {
		out := append([]byte(nil), hello[recordHeaderLen:recordHeaderLen+handshakeHeaderLen]...)
		out[0] = msgType
		out[6], out[7], out[8] = byte(offset>>16), byte(offset>>8), byte(offset)
		out[9], out[10], out[11] = byte(len(data)>>16), byte(len(data)>>8), byte(len(data))
		return append(out, data...)
	}
	record := func(seq byte, fragment []byte) []byte {
		out := append([]byte(nil), hello[:recordHeaderLen]...)
		out[10] = seq
		out[11], out[12] = byte(len(fragment)>>8), byte(len(fragment))
		return append(out, fragment...)
	}
	garbage := make([]byte, 20)
	junkRest := make([]byte, len(body)-10)
	for _, junk := range [][]byte{garbage, junkRest} {
		for i := range junk {
			junk[i] = 0xa5
		}
	}
	cases := []struct {
		name      string
		datagrams [][]byte
		answered  bool
	}{
		// A fragment of another type for the same message_seq is dropped: it
		// carries the genuine rest of the message, so had it been kept the
		// ClientHello would be complete.
		{"a fragment of another type is dropped", [][]byte{
			record(0, fragment(1, 0, body[:10])),
			record(1, fragment(99, 10, body[10:])),
		}, false},
		// ...and the message completes once the rest arrives with its type.
		// The wrong-type fragment is as long as the rest: had it been kept,
		// it would cover the genuine one and the ClientHello would be junk.
		{"the message completes with fragments of its own type", [][]byte{
			record(0, fragment(1, 0, body[:10])),
			record(1, fragment(99, 10, junkRest)),
			record(2, fragment(1, 10, body[10:])),
		}, true},
		{"a stored fragment wins over an equal one at its offset", [][]byte{
			record(0, fragment(1, 0, body[:10])),
			record(1, fragment(1, 0, garbage[:10])),
			record(2, fragment(1, 10, body[10:])),
		}, true},
		{"a longer fragment replaces the ones it covers", [][]byte{
			record(0, fragment(1, 0, garbage[:10])),
			record(1, fragment(1, 0, body[:20])),
			record(2, fragment(1, 20, body[20:])),
		}, true},
	}
	for _, c := range cases {
		a, b := udpConn(t), udpConn(t)
		id, _ := GenerateIdentity()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		srv, err := dtls.Server(a, b.LocalAddr(), &dtls.Config{
			Certificates: []tls.Certificate{id.cert},
			CipherSuites: []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.HandshakeContext(ctx) }()
		for _, d := range c.datagrams {
			if _, err := b.WriteTo(d, a.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		reply := make([]byte, 2048)
		wait := 3 * time.Second
		if !c.answered {
			wait = time.Second
		}
		_ = b.SetReadDeadline(time.Now().Add(wait))
		n, _, err := b.ReadFrom(reply)
		// HelloVerifyRequest is handshake type 3.
		answered := err == nil && n > recordHeaderLen && reply[0] == contentTypeHandshake && reply[recordHeaderLen] == 3
		if answered != c.answered {
			t.Errorf("%s: answered %v, want %v: pion no longer reassembles as groupGuard assumes (n=%d err=%v first bytes %x)",
				c.name, answered, c.answered, n, err, reply[:min(n, 14)])
		}
		cancel()
		srv.Close()
		a.Close()
		b.Close()
	}
}

// capturedClientHello returns the first datagram a pion client sends: one
// record holding an unfragmented ClientHello.
func capturedClientHello(t *testing.T) []byte {
	t.Helper()
	a, b := udpConn(t), udpConn(t)
	defer a.Close()
	defer b.Close()
	id, _ := GenerateIdentity()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := dtls.Client(b, a.LocalAddr(), &dtls.Config{
		Certificates:       []tls.Certificate{id.cert},
		CipherSuites:       []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		EllipticCurves:     []elliptic.Curve{elliptic.P384},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	go func() { _ = cli.HandshakeContext(ctx) }()
	buf := make([]byte, 2048)
	_ = a.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := a.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no ClientHello from pion: %v", err)
	}
	hello := buf[:n]
	if n < recordHeaderLen+handshakeHeaderLen+40 || hello[0] != contentTypeHandshake || hello[recordHeaderLen] != 1 ||
		int(hello[11])<<8|int(hello[12]) != n-recordHeaderLen {
		t.Fatalf("unexpected first datagram from pion (%d bytes)", n)
	}
	return hello
}
