package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/neon9809/cf-dns-select/relay"
)

// Config contains relay settings and the small Cloudflare candidate scanner
// settings. Unknown fields in older config files are ignored, so old DNS
// configuration can be migrated without being used or written back.
type Config struct {
	IPFile          string  `json:"ip_file"`
	Port            int     `json:"port"`
	Httping         bool    `json:"httping"`
	CFColo          string  `json:"cfcolo"`
	MaxDelay        int     `json:"max_delay"`
	MinSpeed        float64 `json:"min_speed"`
	TestCount       int     `json:"test_count"`
	PingTimes       int     `json:"ping_times"`
	Routines        int     `json:"routines"`
	TestAll         bool    `json:"test_all"`
	DisableDownload bool    `json:"disable_download"`
	TestURL         string  `json:"test_url"`
	TestIPv6        bool    `json:"test_ipv6"`
	IntervalMinutes int     `json:"interval_minutes"`
	RunOnStart      bool    `json:"run_on_start"`
	TLSEnabled      bool    `json:"tls_enabled"`
	TLSListen       string  `json:"tls_listen"`
	TLSCertFile     string  `json:"tls_cert_file,omitempty"`
	TLSKeyFile      string  `json:"tls_key_file,omitempty"`

	RelayRoutes     []relay.Route     `json:"relay_routes,omitempty"`
	RelaySelections []relay.Selection `json:"relay_selections,omitempty"`
	LastResultIP    string            `json:"last_result_ip,omitempty"`
	LastResultTime  string            `json:"last_result_time,omitempty"`
}

var (
	cfgPath     = "config.json"
	cfgPathOnce sync.Once
)

func resolveCfgPath() string {
	cfgPathOnce.Do(func() {
		if p := os.Getenv("DSA_CONFIG"); p != "" {
			cfgPath = p
		}
	})
	return cfgPath
}

func Default() *Config {
	return &Config{IPFile: "ip.txt", Port: 443, TestCount: 10, PingTimes: 4, Routines: 200, IntervalMinutes: 60, TestIPv6: true, TLSListen: "0.0.0.0:18443"}
}

func Load() (*Config, error) {
	c := Default()
	data, err := os.ReadFile(resolveCfgPath())
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) Save() error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(resolveCfgPath())
	tmp, err := os.CreateTemp(dir, ".cfs-config-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, resolveCfgPath()); err != nil {
		return err
	}
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return nil
}

func (c *Config) Clone() Config {
	cp := *c
	cp.RelayRoutes = append([]relay.Route(nil), c.RelayRoutes...)
	cp.RelaySelections = append([]relay.Selection(nil), c.RelaySelections...)
	for i := range cp.RelaySelections {
		cp.RelaySelections[i].Candidates = append([]string(nil), c.RelaySelections[i].Candidates...)
		cp.RelaySelections[i].Results = append([]relay.ProbeResult(nil), c.RelaySelections[i].Results...)
	}
	return cp
}

// ApplyUpdateFields accepts scanner, scheduler and relay settings only. Legacy
// DNS fields in a request are ignored and can no longer be persisted.
func (c *Config) ApplyUpdateFields(in Config, present map[string]bool) {
	old := c.Clone()
	apply := func(k string) bool { return present[k] }
	if apply("ip_file") {
		c.IPFile = in.IPFile
		if c.IPFile == "" {
			c.IPFile = "ip.txt"
		}
	}
	if apply("port") {
		c.Port = in.Port
		if c.Port <= 0 {
			c.Port = 443
		}
	}
	if apply("httping") {
		c.Httping = in.Httping
	}
	if apply("cfcolo") {
		c.CFColo = in.CFColo
	}
	if apply("max_delay") {
		c.MaxDelay = in.MaxDelay
	}
	if apply("min_speed") {
		c.MinSpeed = in.MinSpeed
	}
	if apply("test_count") {
		c.TestCount = in.TestCount
		if c.TestCount <= 0 {
			c.TestCount = 10
		}
	}
	if apply("ping_times") {
		c.PingTimes = in.PingTimes
		if c.PingTimes <= 0 {
			c.PingTimes = 4
		}
	}
	if apply("routines") {
		c.Routines = in.Routines
		if c.Routines <= 0 {
			c.Routines = 200
		}
	}
	if apply("test_all") {
		c.TestAll = in.TestAll
	}
	if apply("disable_download") {
		c.DisableDownload = in.DisableDownload
	}
	if apply("test_url") {
		c.TestURL = in.TestURL
	}
	if apply("test_ipv6") {
		c.TestIPv6 = in.TestIPv6
	}
	if apply("interval_minutes") {
		c.IntervalMinutes = in.IntervalMinutes
	}
	if apply("run_on_start") {
		c.RunOnStart = in.RunOnStart
	}
	if apply("tls_enabled") {
		c.TLSEnabled = in.TLSEnabled
	}
	if apply("tls_listen") {
		c.TLSListen = in.TLSListen
	}
	if apply("tls_cert_file") {
		c.TLSCertFile = in.TLSCertFile
	}
	if apply("tls_key_file") {
		c.TLSKeyFile = in.TLSKeyFile
	}
	c.LastResultIP, c.LastResultTime = old.LastResultIP, old.LastResultTime
}
