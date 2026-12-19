package relay

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	ProbeHTTPS = "https"
	ProbeWS    = "websocket"
	probeTries = 5
	probeLimit = 8
)

func (r *Route) normalizeProbe() error {
	if r.ProbeMode == "" {
		if r.ProbePath != "" || r.ProbeHost != "" {
			return errors.New("请先选择握手测速方式")
		}
		return nil
	}
	if r.ProbeMode != ProbeHTTPS && r.ProbeMode != ProbeWS {
		return errors.New("握手测速方式必须是 HTTPS 或 WebSocket")
	}
	r.ProbePath = strings.TrimSpace(r.ProbePath)
	if r.ProbePath == "" && r.ProbeMode == ProbeHTTPS {
		r.ProbePath = "/"
	}
	u, err := url.ParseRequestURI(r.ProbePath)
	if err != nil || !strings.HasPrefix(r.ProbePath, "/") || strings.HasPrefix(r.ProbePath, "//") ||
		len(r.ProbePath) > 2048 || strings.ContainsAny(r.ProbePath, "#\\ ") || u.Host != "" || u.IsAbs() {
		return errors.New("请填写以 / 开头的请求路径，不要填写完整 URL 或片段")
	}
	if strings.TrimSpace(r.ProbeHost) != "" {
		r.ProbeHost, err = normalizeDomain(r.ProbeHost)
		if err != nil {
			return errors.New("HTTP Host 必须是完整域名，不带端口或路径")
		}
		if r.ProbeHost == r.Domain {
			r.ProbeHost = ""
		}
	} else {
		r.ProbeHost = ""
	}
	return nil
}

// Probe uses a fresh connection, pins the destination IP, and keeps the real SNI
// and HTTP Host. It neither follows redirects nor sends proxy credentials.
func Probe(ctx context.Context, route Route, ip string) (time.Duration, error) {
	if err := route.normalize(); err != nil {
		return 0, err
	}
	allowed := Candidates([]string{ip})
	if len(allowed) == 0 {
		return 0, errors.New("候选不在 Cloudflare 官方代理地址段")
	}
	return probe(ctx, route, (&net.Dialer{}).DialContext, net.JoinHostPort(allowed[0], "443"), nil)
}

func probe(ctx context.Context, route Route, dial func(context.Context, string, string) (net.Conn, error), address string, clientTransport *http.Transport) (time.Duration, error) {
	if route.ProbeMode == "" {
		return 0, errors.New("未启用握手测速")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if clientTransport == nil {
		clientTransport = &http.Transport{}
	}
	transport := clientTransport.Clone()
	transport.DisableKeepAlives = true
	transport.MaxResponseHeaderBytes = 32 << 10
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx, "tcp", address)
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+route.Domain+route.ProbePath, nil)
	if err != nil {
		return 0, err
	}
	if route.ProbeHost != "" {
		req.Host = route.ProbeHost
	}
	var accept string
	if route.ProbeMode == ProbeWS {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return 0, err
		}
		key := base64.StdEncoding.EncodeToString(nonce[:])
		hash := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // required by RFC 6455
		accept = base64.StdEncoding.EncodeToString(hash[:])
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", key)
	}
	start := time.Now()
	resp, err := transport.RoundTrip(req)
	elapsed := time.Since(start)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if route.ProbeMode == ProbeHTTPS && resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return elapsed, nil
	}
	if route.ProbeMode == ProbeWS && resp.StatusCode == http.StatusSwitchingProtocols &&
		strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
		resp.Header.Get("Sec-WebSocket-Accept") == accept {
		for _, value := range resp.Header.Values("Connection") {
			for _, token := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
					return elapsed, nil
				}
			}
		}
	}
	return 0, errors.New("目标未返回预期的握手响应")
}

type ProbeResult struct {
	IP       string `json:"ip"`
	Success  int    `json:"success"`
	Attempts int    `json:"attempts"`
	MedianMS int64  `json:"median_ms"`
}

type Selection struct {
	Route      Route         `json:"route"`
	TestedAt   time.Time     `json:"tested_at"`
	Candidates []string      `json:"candidates"`
	Results    []ProbeResult `json:"results"`
}

// Measure compares candidates in interleaved rounds, without publishing partial
// results. Only candidates passing every sample can replace the current IP.
func Measure(ctx context.Context, route Route, previous, raw []string, check func(context.Context, Route, string) (time.Duration, error)) (Selection, bool) {
	previous = Candidates(previous)
	var current string
	if len(previous) > 0 {
		current = previous[0]
	}
	ips := limitCandidates(append(append([]string(nil), previous...), raw...), probeLimit)
	selected := Selection{Route: route, Results: []ProbeResult{}, Candidates: previous}
	samples := make(map[string][]time.Duration, len(ips))
	for round := range probeTries {
		for j := range ips {
			if ctx.Err() != nil {
				return Selection{}, false
			}
			ip := ips[(j+round)%len(ips)]
			if elapsed, err := check(ctx, route, ip); err == nil {
				samples[ip] = append(samples[ip], elapsed)
			}
		}
	}
	if ctx.Err() != nil {
		return Selection{}, false
	}
	selected.TestedAt = time.Now()
	for _, ip := range ips {
		s := samples[ip]
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		r := ProbeResult{IP: ip, Success: len(s), Attempts: probeTries}
		if len(s) > 0 {
			r.MedianMS = ((s[(len(s)-1)/2] + s[len(s)/2]) / 2).Milliseconds()
		}
		selected.Results = append(selected.Results, r)
	}
	sort.SliceStable(selected.Results, func(i, j int) bool {
		a, b := selected.Results[i], selected.Results[j]
		if a.Success != b.Success {
			return a.Success > b.Success
		}
		return a.MedianMS < b.MedianMS
	})
	if len(selected.Results) == 0 || selected.Results[0].Success != probeTries {
		return selected, true
	}
	winner := selected.Results[0].IP
	for _, r := range selected.Results {
		// A healthy incumbent only moves for >= 10% and >= 30ms improvement.
		if r.IP == current && r.Success == probeTries &&
			(r.MedianMS-selected.Results[0].MedianMS < 30 || selected.Results[0].MedianMS*10 > r.MedianMS*9) {
			winner = current
			break
		}
	}
	ordered := []string{winner}
	for _, r := range selected.Results {
		if r.Success == probeTries {
			ordered = append(ordered, r.IP)
		}
	}
	selected.Candidates = Candidates(ordered)
	return selected, true
}
