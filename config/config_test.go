package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neon9809/cf-dns-select/relay"
)

func TestLoadMigratesLegacyDNSFieldsAndSaveWritesRelayOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	old := `{"adguard_instances":[{"url":"http://dns.invalid"}],"custom_domains":["old.invalid"],"last_result_ip":"108.162.198.223","interval_minutes":60,"relay_routes":[{"port":13570,"domain":"cdn.example.com","probe_mode":"websocket","probe_path":"/ws"}],"relay_selections":[{"route":{"port":13570,"domain":"cdn.example.com","probe_mode":"websocket","probe_path":"/ws"},"candidates":["108.162.198.223"]}]}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DSA_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RelayRoutes) != 1 || cfg.RelayRoutes[0].Domain != "cdn.example.com" {
		t.Fatalf("relay routes not migrated: %+v", cfg.RelayRoutes)
	}
	if len(cfg.RelaySelections) != 1 || cfg.RelaySelections[0].Candidates[0] != "108.162.198.223" {
		t.Fatalf("relay selections not migrated: %+v", cfg.RelaySelections)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "adguard_instances") || strings.Contains(text, "custom_domains") {
		t.Fatalf("legacy fields persisted: %s", text)
	}
	if !strings.Contains(text, "relay_routes") || !strings.Contains(text, "relay_selections") {
		t.Fatalf("relay fields missing: %s", text)
	}
}

func TestCloneCopiesRelaySelections(t *testing.T) {
	cfg := &Config{RelayRoutes: []relay.Route{{Port: 13570, Domain: "cdn.example.com"}}, RelaySelections: []relay.Selection{{Candidates: []string{"172.64.53.67"}}}}
	clone := cfg.Clone()
	clone.RelayRoutes[0].Domain = "changed.example.com"
	clone.RelaySelections[0].Candidates[0] = "172.64.53.68"
	if cfg.RelayRoutes[0].Domain != "cdn.example.com" || cfg.RelaySelections[0].Candidates[0] != "172.64.53.67" {
		t.Fatal("clone shares relay slices")
	}
}
