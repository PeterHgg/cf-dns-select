// Package relay forwards TLS over TCP to the active Cloudflare edge without terminating TLS.
package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	upstreamFirstByteTimeout = 3 * time.Second
	upstreamWriteTimeout     = 5 * time.Second
)

type Route struct {
	Port      int    `json:"port"`
	Domain    string `json:"domain"`
	ProbeMode string `json:"probe_mode,omitempty"` // empty keeps the legacy shared selection
	ProbePath string `json:"probe_path,omitempty"`
	ProbeHost string `json:"probe_host,omitempty"` // defaults to Domain; used as HTTP Host, not TLS SNI
}

func (r Route) Key() string { return strconv.Itoa(r.Port) + ":" + r.Domain }

// Use the official Cloudflare proxy ranges, not the editable speed-test IP file.
// https://www.cloudflare.com/ips/
var cloudflare = func() []netip.Prefix {
	var out []netip.Prefix
	for _, cidr := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22
198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(cidr))
	}
	return out
}()

// Candidates limits relay destinations to Cloudflare IPs, deduplicating in input order.
func Candidates(raw []string) []string { return limitCandidates(raw, 5) }

func limitCandidates(raw []string, limit int) []string {
	out := make([]string, 0, limit)
	seen := make(map[netip.Addr]bool)
	for _, value := range raw {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if seen[addr] {
			continue
		}
		for _, prefix := range cloudflare {
			if prefix.Contains(addr) {
				seen[addr] = true
				out = append(out, addr.String())
				break
			}
		}
		if len(out) == cap(out) {
			break
		}
	}
	return out
}

func (r *Route) normalize() error {
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("透传端口必须是 1–65535 的整数")
	}
	var err error
	r.Domain, err = normalizeDomain(r.Domain)
	if err != nil {
		return err
	}
	return r.normalizeProbe()
}

func normalizeDomain(domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	labels := strings.Split(domain, ".")
	_, ipErr := netip.ParseAddr(domain)
	if len(labels) < 2 || len(domain) > 253 || ipErr == nil {
		return "", errors.New("请输入完整域名，例如 cdn.example.com，不要填写 IP、URL 或通配符")
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("透传域名格式错误")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("透传域名格式错误：不要填写 URL 或通配符")
			}
		}
	}
	return domain, nil
}

type boundRoute struct {
	Route
	traffic *routeTraffic
}

type listener struct {
	net.Listener
	routes map[string]boundRoute // immutable snapshot; replaced under Manager.mu
}

type Manager struct {
	mu            sync.Mutex
	listeners     map[int]*listener
	traffic       map[string]*routeTraffic
	total         trafficCounters
	nextTrafficID uint64
	candidates    func(Route) []string
	listen        func(string, string) (net.Listener, error)
	dial          func(context.Context, string, string) (net.Conn, error)
	limit         chan struct{}
}

func New(candidates func(Route) []string) *Manager {
	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond, KeepAlive: 30 * time.Second}
	return &Manager{listeners: make(map[int]*listener), candidates: candidates,
		listen: net.Listen, dial: dialer.DialContext, limit: make(chan struct{}, 512)}
}

// NormalizeRoutes validates a copy so measurement and forwarding use the same route values.
// NormalizeDomain validates and canonicalizes a target SNI domain.
func NormalizeDomain(domain string) (string, error) { return normalizeDomain(domain) }

func NormalizeRoutes(routes []Route) ([]Route, error) {
	clean := append([]Route{}, routes...)
	seen := make(map[string]bool, len(clean))
	for i := range clean {
		route := &clean[i]
		if err := route.normalize(); err != nil {
			return nil, fmt.Errorf("第 %d 条规则：%w", i+1, err)
		}
		key := route.Key()
		if seen[key] {
			return nil, fmt.Errorf("端口 %d 与域名 %s 的组合重复", route.Port, route.Domain)
		}
		seen[key] = true
	}
	return clean, nil
}

// Apply binds all new ports before saving. If a bind or save fails, the existing routes remain in effect.
func (m *Manager) Apply(routes []Route, save func([]Route) error) error {
	clean, err := NormalizeRoutes(routes)
	if err != nil {
		return err
	}
	byPort := make(map[int]map[string]boundRoute)
	for _, route := range clean {
		if byPort[route.Port] == nil {
			byPort[route.Port] = make(map[string]boundRoute)
		}
		byPort[route.Port][route.Domain] = boundRoute{Route: route}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	created := make(map[int]*listener)
	defer func() {
		for _, l := range created {
			_ = l.Close()
		}
	}()
	for port := range byPort {
		if m.listeners[port] != nil {
			continue
		}
		ln, err := m.listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			return fmt.Errorf("无法监听 TCP %d，请检查端口占用或监听权限：%w", port, err)
		}
		created[port] = &listener{Listener: ln}
	}
	if save != nil {
		if err := save(clean); err != nil {
			return fmt.Errorf("保存透传配置失败：%w", err)
		}
	}
	traffic := make(map[string]*routeTraffic, len(clean))
	for _, route := range clean {
		key := route.Key()
		counter := m.traffic[key]
		if counter == nil {
			m.nextTrafficID++
			counter = &routeTraffic{id: m.nextTrafficID, port: route.Port, domain: route.Domain}
		}
		traffic[key] = counter
		byPort[route.Port][route.Domain] = boundRoute{Route: route, traffic: counter}
	}
	m.traffic = traffic
	for port, ln := range m.listeners {
		if domains, keep := byPort[port]; keep {
			ln.routes = domains
		} else {
			_ = ln.Close()
			delete(m.listeners, port)
		}
	}
	for port, ln := range created {
		ln.routes = byPort[port]
		m.listeners[port] = ln
		delete(created, port)
		go m.serve(ln)
	}
	return nil
}

func (m *Manager) serve(ln *listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case m.limit <- struct{}{}:
			m.mu.Lock()
			domains := ln.routes
			m.mu.Unlock()
			go func() {
				defer func() { <-m.limit }()
				m.forward(conn, domains)
			}()
		default:
			_ = conn.Close()
		}
	}
}

// Inspect the original ClientHello with Go's TLS parser, preserving bytes for
// replay. Never send a TLS response or permit a different destination SNI.
type helloConn struct {
	net.Conn
	reader io.Reader
}

func (c helloConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c helloConn) Write(p []byte) (int, error) { return len(p), nil }

func readHello(conn net.Conn, routes map[string]boundRoute) ([]byte, boundRoute, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	var data bytes.Buffer
	var route boundRoute
	matched := false
	parser := tls.Server(helloConn{conn, io.TeeReader(io.LimitReader(conn, 64<<10), &data)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			route, matched = routes[strings.ToLower(hello.ServerName)]
			return nil, errors.New("停止解析：不终止客户端 TLS")
		},
	})
	_ = parser.Handshake()
	return data.Bytes(), route, matched
}

func (m *Manager) forward(client net.Conn, routes map[string]boundRoute) {
	defer client.Close()
	hello, route, ok := readHello(client, routes)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	for _, ip := range Candidates(m.candidates(route.Route)) {
		up, err := m.dial(ctx, "tcp", net.JoinHostPort(ip, "443"))
		if err != nil {
			continue
		}
		ready, err := writeHelloAndWait(up, hello)
		if err != nil {
			_ = up.Close()
			continue
		}
		cancel()
		defer up.Close()
		c := route.traffic
		c.upload.Add(uint64(len(hello)))
		m.total.upload.Add(uint64(len(hello)))
		c.connections.Add(1)
		m.total.connections.Add(1)
		defer c.connections.Add(-1)
		defer m.total.connections.Add(-1)
		if _, err := client.Write(ready); err != nil {
			return
		}
		c.download.Add(uint64(len(ready)))
		m.total.download.Add(uint64(len(ready)))
		done := make(chan struct{})
		go func() { pump(up, client, &c.upload, &m.total.upload); close(done) }()
		pump(client, up, &c.download, &m.total.download)
		<-done
		return
	}
}

// writeHelloAndWait writes the original ClientHello and waits for the first
// upstream byte before the connection is committed. If the edge accepts TCP
// but does not answer TLS promptly, the caller can replay the hello to a
// different candidate without ever mixing two upstream sessions.
func writeHelloAndWait(up net.Conn, hello []byte) ([]byte, error) {
	return writeHelloAndWaitTimeout(up, hello, upstreamFirstByteTimeout)
}

func writeHelloAndWaitTimeout(up net.Conn, hello []byte, timeout time.Duration) ([]byte, error) {
	_ = up.SetWriteDeadline(time.Now().Add(upstreamWriteTimeout))
	if _, err := up.Write(hello); err != nil {
		return nil, err
	}
	_ = up.SetReadDeadline(time.Now().Add(timeout))
	first := make([]byte, 1)
	if _, err := io.ReadFull(up, first); err != nil {
		return nil, err
	}
	_ = up.SetReadDeadline(time.Time{})
	_ = up.SetWriteDeadline(time.Time{})
	return first, nil
}

type idleConn struct {
	net.Conn
	written *atomic.Uint64
	total   *atomic.Uint64
}

func (c idleConn) Read(p []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	return c.Conn.Read(p)
}

func (c idleConn) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	n, err := c.Conn.Write(p)
	if n > 0 && c.written != nil {
		c.written.Add(uint64(n))
		c.total.Add(uint64(n))
	}
	return n, err
}

func pump(to, from net.Conn, written, total *atomic.Uint64) {
	if _, err := io.Copy(idleConn{Conn: to, written: written, total: total}, idleConn{Conn: from}); err != nil {
		_ = to.Close()
		_ = from.Close()
	} else if tcp, ok := to.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}
