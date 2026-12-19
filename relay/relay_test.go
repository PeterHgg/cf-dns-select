package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestCandidates(t *testing.T) {
	got := Candidates([]string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "104.31.0.1", "172.64.53.69", "::ffff:172.64.53.69", "2606:4700::1", "2606:4700::2%eth0"})
	if !reflect.DeepEqual(got, []string{"172.64.53.69", "2606:4700::1"}) {
		t.Fatal(got)
	}
}

func TestApplyValidationAndRollback(t *testing.T) {
	m := New(func(Route) []string { return nil })
	m.listen = func(_, _ string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	t.Cleanup(func() { _ = m.Apply(nil, nil) })
	const port, newPort = 25000, 65535
	route := Route{Port: port, Domain: "  CDN.Example.com. "}
	if err := m.Apply([]Route{route}, nil); err != nil {
		t.Fatal(err)
	}
	original := m.listeners[port]
	normalized := Route{Port: port, Domain: "cdn.example.com"}
	want := map[string]boundRoute{normalized.Domain: {Route: normalized, traffic: m.traffic[normalized.Key()]}}
	if !reflect.DeepEqual(original.routes, want) {
		t.Fatal(original.routes)
	}
	for _, routes := range [][]Route{
		{{Port: 0, Domain: "cdn.example.com"}}, {{Port: 65536, Domain: "cdn.example.com"}},
		{route, {Port: port, Domain: "cdn.example.com"}}, {{Port: port, Domain: "*.example.com"}},
		{{Port: port, Domain: "https://example.com/rn"}}, {{Port: port, Domain: "8.8.8.8"}},
	} {
		if err := m.Apply(routes, nil); err == nil {
			t.Fatalf("accepted invalid routes: %v", routes)
		}
	}
	changed := []Route{{Port: port, Domain: "changed.example.com"}, {Port: newPort, Domain: "changed.example.com"}}
	if err := m.Apply(changed, func([]Route) error { return errors.New("disk full") }); err == nil {
		t.Fatal("save failure ignored")
	}
	if m.listeners[port] != original || m.listeners[newPort] != nil || !reflect.DeepEqual(original.routes, want) {
		t.Fatal("failed apply changed active routes")
	}
	m.listen = func(_, _ string) (net.Listener, error) { return nil, errors.New("port occupied") }
	if err := m.Apply(changed, func([]Route) error {
		t.Error("saved before checking the new port")
		return nil
	}); err == nil || m.listeners[port] != original || !reflect.DeepEqual(original.routes, want) {
		t.Fatal("bind failure not rolled back")
	}
}

func TestHelloWaitRetriesAfterSilentUpstream(t *testing.T) {
	server, peer := net.Pipe()
	defer peer.Close()
	go func() {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(peer, buf)
		time.Sleep(50 * time.Millisecond)
		_, _ = peer.Write([]byte{0x16, 0x03, 0x03})
	}()
	if _, err := writeHelloAndWaitTimeout(server, []byte{1, 2, 3}, 10*time.Millisecond); err == nil {
		t.Fatal("silent upstream should fail before first response")
	}
	_ = server.Close()

	server, peer = net.Pipe()
	defer peer.Close()
	go func() {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(peer, buf)
		_, _ = peer.Write([]byte{0x16})
	}()
	got, err := writeHelloAndWaitTimeout(server, []byte{1, 2, 3}, time.Second)
	if err != nil || !reflect.DeepEqual(got, []byte{0x16}) {
		t.Fatalf("first upstream response not accepted: got=%v err=%v", got, err)
	}
}

func TestRelayTLSPassthroughAndRotation(t *testing.T) {
	const port, domain, secondDomain = 25000, "cdn.example.com", "backup.example.com"
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain, secondDomain}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	edge, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = edge.Close() })
	go func() {
		for {
			conn, err := edge.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	var rotate atomic.Bool
	var attempts, secondEdgeAttempts atomic.Int32
	m := New(func(route Route) []string {
		if route.Domain == secondDomain && route.ProbeMode == ProbeWS && route.ProbePath == "/ws" {
			return []string{"172.64.53.70"}
		}
		if rotate.Load() {
			return []string{"172.64.53.69"}
		}
		return []string{"172.64.53.67", "127.0.0.1", "172.64.53.68"}
	})
	m.listen = func(_, _ string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	m.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts.Add(1)
		switch address {
		case "172.64.53.67:443":
			return nil, errors.New("edge unavailable")
		case "172.64.53.68:443", "172.64.53.69:443", "172.64.53.70:443":
			if address == "172.64.53.70:443" {
				secondEdgeAttempts.Add(1)
			} else if (address == "172.64.53.69:443") != rotate.Load() {
				t.Errorf("unexpected edge: %s", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, edge.Addr().String())
		default:
			t.Errorf("unsafe edge: %s", address)
			return nil, errors.New("unexpected address")
		}
	}
	if err := m.Apply([]Route{{Port: port, Domain: domain}}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Apply(nil, nil) })
	ln := m.listeners[port]
	address := ln.Addr().String()
	open := func(name string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, &tls.Config{ServerName: name, RootCAs: roots})
	}
	for _, name := range []string{secondDomain, "other.example.com", "127.0.0.1"} {
		if conn, err := open(name); err == nil {
			conn.Close()
			t.Fatalf("accepted SNI %s", name)
		}
	}
	if n := attempts.Load(); n != 0 {
		t.Fatalf("invalid SNI made %d upstream connections", n)
	}
	first, err := open(domain)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	// Add more than the old six-rule limit, all on the existing listener.
	secondRoute := Route{Port: port, Domain: "  Backup.Example.com. ", ProbeMode: ProbeWS, ProbePath: "/ws"}
	routes := []Route{{Port: port, Domain: domain}, secondRoute}
	for _, name := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"} {
		routes = append(routes, Route{Port: port, Domain: name})
	}
	if err := m.Apply(routes, nil); err != nil || m.listeners[port] != ln || len(m.listeners) != 1 {
		t.Fatalf("adding domains did not reuse the listener: %v", err)
	}
	rotate.Store(true)
	stillAllowed, err := open(domain)
	if err != nil {
		t.Fatalf("adding a domain blocked the original SNI: %v", err)
	}
	stillAllowed.Close()
	second, err := open("BACKUP.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	byDomain := func() map[string]Traffic {
		out := make(map[string]Traffic)
		_, rules := m.TrafficSnapshot()
		for _, c := range rules {
			out[c.Domain] = c
		}
		return out
	}
	before := byDomain()
	payload := make([]byte, 128<<10)
	if _, err := second.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(second, payload); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	prev := before[secondDomain]
	for {
		got := byDomain()[secondDomain]
		if got.Upload >= prev.Upload+uint64(len(payload)) && got.Download >= prev.Download+uint64(len(payload)) && got.Connections == 1 {
			break
		}
		select {
		case <-timer.C:
			t.Fatalf("incorrect per-domain counters: before=%v after=%v", prev, got)
		case <-time.After(time.Millisecond):
		}
	}
	if err := m.Apply([]Route{secondRoute}, nil); err != nil || m.listeners[port] != ln {
		t.Fatalf("removing one domain did not preserve the listener: %v", err)
	}
	if conn, err := open(domain); err == nil {
		conn.Close()
		t.Fatal("removed SNI was accepted")
	}
	third, err := open(secondDomain)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if err := m.Apply(nil, nil); err != nil || len(m.listeners) != 0 {
		t.Fatalf("removing the last domain did not close the listener: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener still open: %v", err)
	}
	beforeRemoval, rules := m.TrafficSnapshot()
	if len(rules) != 0 || beforeRemoval.Connections != 3 {
		t.Fatalf("removed rules lost their existing connections: total=%+v rules=%+v", beforeRemoval, rules)
	}
	for _, conn := range []*tls.Conn{first, second, third} {
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, "hello"); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, 5)
		if _, err := io.ReadFull(conn, data); err != nil || string(data) != "hello" {
			t.Fatalf("TLS payload was not relayed: %q, %v", data, err)
		}
	}
	for _, conn := range []*tls.Conn{first, second, third} {
		_ = conn.Close()
	}
	deadline := time.Now().Add(time.Second)
	for {
		total, _ := m.TrafficSnapshot()
		if total.Connections == 0 && total.Upload > beforeRemoval.Upload && total.Download > beforeRemoval.Download {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("total stopped tracking removed rules: before=%+v after=%+v", beforeRemoval, total)
		}
		time.Sleep(time.Millisecond)
	}
	if n := attempts.Load(); n != 5 {
		t.Fatalf("expected four accepted connections plus one fallback, got %d outbound attempts", n)
	}
	if n := secondEdgeAttempts.Load(); n != 2 {
		t.Fatalf("expected the second domain to use its own edge twice, got %d attempts", n)
	}
}
