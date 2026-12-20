package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/neon9809/cf-dns-select/config"
	"github.com/neon9809/cf-dns-select/relay"
	"github.com/neon9809/cf-dns-select/speedtest"
)

//go:embed static
var staticFS embed.FS

var version = "dev"

func SetVersion(v string) { version = v }

type Status struct {
	Running       bool                `json:"running"`
	Progress      *speedtest.Progress `json:"progress,omitempty"`
	LastRunTime   string              `json:"last_run_time"`
	LastError     string              `json:"last_error,omitempty"`
	BestIP        string              `json:"best_ip,omitempty"`
	BestDelayMs   float64             `json:"best_delay_ms,omitempty"`
	BestSpeedMBps float64             `json:"best_speed_mbps,omitempty"`
	BestColo      string              `json:"best_colo,omitempty"`
	Results       []speedtest.Result  `json:"results,omitempty"`
}

type RunRecord struct {
	Time      string             `json:"time"`
	Trigger   string             `json:"trigger"`
	OK        bool               `json:"ok"`
	Error     string             `json:"error,omitempty"`
	BestIP    string             `json:"best_ip,omitempty"`
	DelayMs   float64            `json:"delay_ms,omitempty"`
	SpeedMBps float64            `json:"speed_mbps,omitempty"`
	Colo      string             `json:"colo,omitempty"`
	DurationS float64            `json:"duration_s"`
	Results   []speedtest.Result `json:"results,omitempty"`
}

const maxRunHistory = 10
const maxStatusResults = 100

type pendingRelay struct {
	ip        string
	confirmed int
}

type Server struct {
	cfg     *config.Config
	relay   *relay.Manager
	traffic trafficMonitor

	password     string
	allowedCIDRs *cidrList
	sessions     *sessionStore
	loginLimit   *loginLimiter

	mu            sync.Mutex
	status        Status
	history       []RunRecord
	running       bool
	runners       sync.WaitGroup
	stopChan      chan struct{}
	ticker        *time.Ticker
	schedInterval int
	watchdogStop  chan struct{}
	activeIP      string
	relayFailures map[string]int
	relayPending  map[string]pendingRelay
}

func New(cfg *config.Config, password string, cidrs *cidrList) (*Server, error) {
	if password == "" {
		return nil, fmt.Errorf("Dashboard 登录密码不能为空")
	}
	routes, err := relay.NormalizeRoutes(cfg.RelayRoutes)
	if err != nil {
		return nil, fmt.Errorf("透传规则无效: %w", err)
	}
	cfg.RelayRoutes = routes
	s := &Server{
		cfg: cfg, password: password, allowedCIDRs: cidrs,
		sessions: newSessionStore(), loginLimit: newLoginLimiter(),
		relayFailures: make(map[string]int), relayPending: make(map[string]pendingRelay),
	}
	s.relay = relay.New(s.relayCandidatesFor)
	if os.Getenv("DSA_SECURE_COOKIES") == "1" {
		secureCookies = true
	}
	return s, nil
}

const maxRequestBody = 1 << 20

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/login", limitBody(http.HandlerFunc(s.handleLogin)))
	mux.Handle("/api/logout", limitBody(http.HandlerFunc(s.handleLogout)))
	mux.HandleFunc("/api/health", s.handleHealth)
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.Handle("/api/status", limitBody(s.authMiddleware(s.handleStatus)))
	mux.Handle("/api/config", limitBody(s.authMiddleware(s.handleConfig)))
	mux.Handle("/api/run", limitBody(s.authMiddleware(s.handleRun)))
	mux.Handle("/api/relay", limitBody(s.authMiddleware(s.handleRelay)))
	mux.Handle("/api/traffic", limitBody(s.authMiddleware(s.handleTraffic)))
	mux.Handle("/api/domain-check", limitBody(s.authMiddleware(s.handleDomainCheck)))
	mux.Handle("/api/tls", limitBody(s.authMiddleware(s.handleTLS)))
	mux.Handle("/api/acme", limitBody(s.authMiddleware(s.handleAcme)))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": version})
}

func (s *Server) handleDomainCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var input struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || strings.TrimSpace(input.Domain) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 domain"})
		return
	}
	domain, err := relay.NormalizeDomain(input.Domain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	result := testCloudflareDomain(domain)
	writeJSON(w, http.StatusOK, result)
}

func testCloudflareDomain(domain string) map[string]any {
	result := map[string]any{"domain": domain, "is_cloudflare": false}
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("https://" + domain)
	if err != nil {
		result["error"] = err.Error()
		return result
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	server := resp.Header.Get("server")
	ray := resp.Header.Get("cf-ray")
	result["status_code"], result["server"], result["cf_ray"] = resp.StatusCode, server, ray
	result["is_cloudflare"] = strings.EqualFold(server, "cloudflare") || ray != ""
	if !result["is_cloudflare"].(bool) {
		result["error"] = "未检测到 Cloudflare CDN 响应特征"
	}
	return result
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := s.status
	st.Running = s.running
	history := append([]RunRecord(nil), s.history...)
	savedIP, savedTime := s.cfg.LastResultIP, s.cfg.LastResultTime
	primaries := s.relayPrimariesLocked()
	s.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"status": st, "history": history, "saved_best_ip": savedIP, "saved_result_time": savedTime, "relay_primaries": primaries})
}

func (s *Server) tlsStatus(cfg config.Config) map[string]any {
	out := map[string]any{"enabled": cfg.TLSEnabled, "listen": cfg.TLSListen, "cert_file": cfg.TLSCertFile, "key_file": cfg.TLSKeyFile, "source": "未配置"}
	if !cfg.TLSEnabled || cfg.TLSCertFile == "" {
		return out
	}
	b, err := os.ReadFile(cfg.TLSCertFile)
	if err != nil {
		out["status"] = "error"
		out["error"] = "证书文件不可读"
		return out
	}
	block, _ := pem.Decode(b)
	if block == nil {
		out["status"] = "error"
		out["error"] = "PEM 证书无效"
		return out
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		out["status"] = "error"
		out["error"] = "证书解析失败"
		return out
	}
	remain := int(time.Until(cert.NotAfter).Hours() / 24)
	if remain < 0 {
		remain = 0
	}
	domains := cert.DNSNames
	if len(domains) == 0 && cert.Subject.CommonName != "" {
		domains = []string{cert.Subject.CommonName}
	}
	out["status"] = "active"
	out["domain"] = cert.Subject.CommonName
	out["domains"] = domains
	out["issuer"] = cert.Issuer.CommonName
	out["not_before"] = cert.NotBefore.Format(time.RFC3339)
	out["not_after"] = cert.NotAfter.Format(time.RFC3339)
	out["days_left"] = remain
	if x, e := s.loadAcme(); e == nil && x.Domain != "" {
		out["source"] = "acme-dns / Let’s Encrypt"
		out["auto_renew"] = true
		out["acme_domain"] = x.Domain
	} else {
		out["source"] = "手动导入"
		out["auto_renew"] = false
	}
	return out
}

func (s *Server) handleTLS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		cfg := s.cfg.Clone()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, s.tlsStatus(cfg))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Enabled bool   `json:"enabled"`
		Listen  string `json:"listen"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON 格式错误"})
		return
	}
	if !in.Enabled {
		s.mu.Lock()
		s.cfg.TLSEnabled = false
		_ = s.cfg.Save()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	cert, err := tls.X509KeyPair([]byte(in.CertPEM), []byte(in.KeyPEM))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "证书和私钥不匹配或格式无效: " + err.Error()})
		return
	}
	if len(cert.Certificate) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "证书内容为空"})
		return
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无法解析证书"})
		return
	}
	if time.Now().After(leaf.NotAfter) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "证书已过期"})
		return
	}
	if strings.TrimSpace(in.Listen) == "" {
		in.Listen = "0.0.0.0:18443"
	}
	cfgPath := "/app/data/tls/fullchain.pem"
	keyPath := "/app/data/tls/privkey.pem"
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := os.WriteFile(cfgPath, []byte(in.CertPEM), 0600); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := os.WriteFile(keyPath, []byte(in.KeyPEM), 0600); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.cfg.TLSEnabled = true
	s.cfg.TLSListen = in.Listen
	s.cfg.TLSCertFile = cfgPath
	s.cfg.TLSKeyFile = keyPath
	err = s.cfg.Save()
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "listen": in.Listen, "not_after": leaf.NotAfter.Format(time.RFC3339)})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		c := s.cfg.Clone()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, c)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var in config.Config
	if err = json.Unmarshal(body, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var raw map[string]json.RawMessage
	if err = json.Unmarshal(body, &raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	present := make(map[string]bool, len(raw))
	for k := range raw {
		present[k] = true
	}
	s.mu.Lock()
	s.cfg.ApplyUpdateFields(in, present)
	err = s.cfg.Save()
	interval := s.cfg.IntervalMinutes
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "配置保存失败: " + err.Error()})
		return
	}
	s.restartScheduler()
	writeJSON(w, http.StatusOK, map[string]any{"message": "配置已保存", "interval_minutes": interval})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.triggerRun("manual") {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "测速正在进行中"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已开始透传握手测速"})
}
func (s *Server) triggerRun(trigger string) bool {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false
	}
	s.running = true
	s.runners.Add(1)
	s.mu.Unlock()
	go func() {
		defer func() { s.mu.Lock(); s.running = false; s.mu.Unlock(); s.runners.Done() }()
		s.runOnce(trigger)
	}()
	return true
}
func (s *Server) WaitRunners(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { s.runners.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
func (s *Server) pushHistory(r RunRecord) {
	s.history = append([]RunRecord{r}, s.history...)
	if len(s.history) > maxRunHistory {
		s.history = s.history[:maxRunHistory]
	}
}

func (s *Server) runOnce(trigger string) {
	start := time.Now()
	s.mu.Lock()
	cfg := s.cfg.Clone()
	s.mu.Unlock()
	progress := func(p speedtest.Progress) {
		s.mu.Lock()
		s.status.Running = true
		s.status.Progress = &p
		s.mu.Unlock()
	}
	results, err := speedtest.Run(speedtest.Options{IPFile: cfg.IPFile, Port: cfg.Port, Httping: cfg.Httping, CFColo: cfg.CFColo, MaxDelayMs: cfg.MaxDelay, MinSpeedMBps: cfg.MinSpeed, TestCount: cfg.TestCount, PingTimes: cfg.PingTimes, Routines: cfg.Routines, TestAll: cfg.TestAll, DisableDownload: cfg.DisableDownload, URL: cfg.TestURL}, progress)
	now := time.Now().Format("2006-01-02 15:04:05")
	st := Status{LastRunTime: now, Results: []speedtest.Result{}}
	rec := RunRecord{Time: now, Trigger: trigger}
	finish := func() {
		rec.DurationS = time.Since(start).Seconds()
		s.mu.Lock()
		s.status = st
		s.pushHistory(rec)
		s.mu.Unlock()
	}
	if err != nil {
		measured := s.measureRelayRoutes(cfg.RelayRoutes, nil, progress, relay.Probe)
		s.mu.Lock()
		s.saveRelayMeasurementsLocked(measured)
		prev := s.status
		st.Results = prev.Results
		st.BestIP = prev.BestIP
		st.BestDelayMs = prev.BestDelayMs
		st.BestSpeedMBps = prev.BestSpeedMBps
		st.BestColo = prev.BestColo
		s.mu.Unlock()
		st.LastError = err.Error()
		rec.Error = err.Error()
		finish()
		return
	}
	measured := s.measureRelayRoutes(cfg.RelayRoutes, results, progress, relay.Probe)
	best, ok := speedtest.Best(results)
	if !ok {
		s.mu.Lock()
		s.saveRelayMeasurementsLocked(measured)
		s.mu.Unlock()
		st.LastError = "没有可用结果"
		rec.Error = st.LastError
		finish()
		return
	}
	if len(results) > maxStatusResults {
		results = results[:maxStatusResults]
	}
	st.Results = results
	st.BestIP = best.IP
	st.BestDelayMs = best.DelayMs
	st.BestSpeedMBps = best.SpeedMBps
	st.BestColo = best.Colo
	rec.OK = true
	rec.BestIP = best.IP
	rec.DelayMs = best.DelayMs
	rec.SpeedMBps = best.SpeedMBps
	rec.Colo = best.Colo
	rec.Results = append([]speedtest.Result(nil), results...)
	if len(rec.Results) > 20 {
		rec.Results = rec.Results[:20]
	}
	s.mu.Lock()
	prev := s.cfg.RelaySelections
	s.cfg.LastResultIP = best.IP
	s.cfg.LastResultTime = now
	s.applyStableRelayMeasurementsLocked(measured)
	if err = s.cfg.Save(); err != nil {
		s.cfg.RelaySelections = prev
	}
	s.mu.Unlock()
	finish()
	if err != nil {
		log.Printf("[错误] 配置保存失败: %v", err)
	}
}

func (s *Server) RunOnceAndWait() { s.runOnce("manual") }
func (s *Server) StartScheduler(skip bool) {
	s.restartScheduler()
	s.StartWatchdog()
	s.mu.Lock()
	run := s.cfg.RunOnStart
	s.mu.Unlock()
	if skip {
		fmt.Println("本次启动跳过启动测速，保留现有 IP 和定时设置")
	} else if run {
		s.triggerRun("startup")
	}
}
func (s *Server) restartScheduler() {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.cfg.IntervalMinutes
	if i < 0 {
		i = 0
	}
	if s.schedInterval == i {
		return
	}
	s.schedInterval = i
	if s.stopChan != nil {
		close(s.stopChan)
		s.stopChan = nil
	}
	if s.ticker != nil {
		s.ticker.Stop()
		s.ticker = nil
	}
	if i <= 0 {
		return
	}
	stop := make(chan struct{})
	s.stopChan = stop
	s.ticker = time.NewTicker(time.Duration(i) * time.Minute)
	go func(t *time.Ticker) {
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.triggerRun("schedule")
			}
		}
	}(s.ticker)
}

const watchdogInterval = time.Minute
const relayFailureThreshold = 2

func (s *Server) StartWatchdog() {
	s.mu.Lock()
	if s.watchdogStop != nil {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.watchdogStop = stop
	s.mu.Unlock()
	go func() {
		t := time.NewTicker(watchdogInterval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.watchdogOnce()
			}
		}
	}()
	fmt.Println("可达性守护已启动：每分钟检查透传规则")
}
func (s *Server) StopWatchdog() {
	s.mu.Lock()
	if s.watchdogStop != nil {
		close(s.watchdogStop)
		s.watchdogStop = nil
	}
	s.mu.Unlock()
}
func (s *Server) probeRelayRoute(route relay.Route, ip string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := relay.Probe(ctx, route, ip)
	return err == nil
}
func (s *Server) relayRoutePrimary(route relay.Route) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.relaySelectionLocked(route); x != nil && len(x.Candidates) > 0 {
		return x.Candidates[0]
	}
	x := relay.Candidates(s.relayCandidatesLocked())
	if len(x) > 0 {
		return x[0]
	}
	return ""
}
func (s *Server) watchdogOnce() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	routes := append([]relay.Route(nil), s.cfg.RelayRoutes...)
	s.mu.Unlock()
	for _, route := range routes {
		if route.ProbeMode == "" {
			continue
		}
		ip := s.relayRoutePrimary(route)
		if ip == "" || s.probeRelayRoute(route, ip) {
			s.mu.Lock()
			s.relayFailures[route.Key()] = 0
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		s.relayFailures[route.Key()]++
		n := s.relayFailures[route.Key()]
		s.mu.Unlock()
		if n >= relayFailureThreshold {
			s.switchRelayToCandidate(route)
		}
	}
}
func (s *Server) switchRelayToCandidate(route relay.Route) {
	s.mu.Lock()
	var cs []string
	if x := s.relaySelectionLocked(route); x != nil {
		cs = append(cs, x.Candidates...)
	} else {
		cs = relay.Candidates(s.relayCandidatesLocked())
	}
	cur := ""
	if len(cs) > 0 {
		cur = cs[0]
	}
	s.mu.Unlock()
	for _, ip := range cs[1:] {
		if !s.probeRelayRoute(route, ip) {
			continue
		}
		s.mu.Lock()
		x := s.relaySelectionLocked(route)
		ok := x != nil && len(x.Candidates) > 0 && x.Candidates[0] == cur
		if ok {
			x.Candidates = relay.Candidates(append([]string{ip}, x.Candidates...))
			if err := s.cfg.Save(); err != nil {
				ok = false
				log.Printf("[守护] 保存备选失败: %v", err)
			}
		}
		if ok {
			s.relayFailures[route.Key()] = 0
		}
		s.mu.Unlock()
		if ok {
			log.Printf("[守护] %s 切换到 %s（仅影响新连接）", route.Key(), ip)
		}
		return
	}
}
