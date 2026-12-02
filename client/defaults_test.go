package main

import (
	"slices"
	"testing"
)

func TestFreshPairingDefaultsAndKillSwitchHosts(t *testing.T) {
	if defaultArenaBaseURL != "https://arena.adversario.ai" {
		t.Fatalf("unexpected Arena default: %q", defaultArenaBaseURL)
	}
	if serverHost != "wg-byoc.adversario.ai" {
		t.Fatalf("unexpected tunnel default: %q", serverHost)
	}

	hosts := allowedControlPlaneHosts(&Config{}, defaultArenaBaseURL)
	slices.Sort(hosts)
	want := []string{"arena.adversario.ai", "wg-byoc.adversario.ai"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("fresh allowlist = %v, want %v", hosts, want)
	}
}

func TestExistingPairingKeepsItsConfiguredHosts(t *testing.T) {
	cfg := &Config{
		ServerHost:   "wg-byoc.adversario.cl",
		ArenaBaseURL: "https://arena.adversario.cl",
	}
	hosts := allowedControlPlaneHosts(cfg, defaultArenaBaseURL)
	slices.Sort(hosts)
	want := []string{"arena.adversario.ai", "arena.adversario.cl", "wg-byoc.adversario.cl"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("existing allowlist = %v, want %v", hosts, want)
	}
}
