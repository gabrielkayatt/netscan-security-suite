package main

import (
	"testing"
)

func TestIP4MapperRules(t *testing.T) {
	m := newIP4Mapper()
	// Pre-populate negative cache for external IPv6 so tests never hit the network.
	m.v6ToV4["2600:1419:4600:a99::ae0"] = ""

	// 1) Local IPv6 -> local IPv4 via SeedLocal
	m.SeedLocal()
	if got := m.Resolve("::1", ""); got != "127.0.0.1" {
		t.Fatalf("expected ::1 -> 127.0.0.1, got %q", got)
	}

	// 2) LAN MAC learned from private IPv4 packet
	m.Observe(&dissected{
		ethSrc: "d4:d6:df:e3:51:06",
		src:    "192.168.15.1",
		ethDst: "30:c5:99:13:99:20",
		dst:    "192.168.15.4",
	})
	if got := m.Resolve("d4:d6:df:e3:51:06", "d4:d6:df:e3:51:06"); got != "192.168.15.1" {
		t.Fatalf("expected LAN MAC -> 192.168.15.1, got %q", got)
	}
	// Broadcast/multicast MAC must stay intact
	if got := m.Resolve("ff:ff:ff:ff:ff:ff", "ff:ff:ff:ff:ff:ff"); got != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("broadcast MAC must not be rewritten, got %q", got)
	}

	// 3) Link-local IPv6 resolves via LAN MAC
	if got := m.Resolve("fe80::d6d6:dfff:fee3:5106", "d4:d6:df:e3:51:06"); got != "192.168.15.1" {
		t.Fatalf("expected fe80::... -> 192.168.15.1 via MAC, got %q", got)
	}

	// 4) Public IPv4 MUST NOT overwrite router MAC entry
	m.Observe(&dissected{
		ethSrc: "d4:d6:df:e3:51:06",
		src:    "8.8.8.8",
		ethDst: "30:c5:99:13:99:20",
		dst:    "192.168.15.4",
	})
	if got := m.Resolve("d4:d6:df:e3:51:06", "d4:d6:df:e3:51:06"); got != "192.168.15.1" {
		t.Fatalf("public IP polluted router MAC mapping: got %q", got)
	}

	// 5) Global external IPv6 MUST NOT resolve to router IPv4 via router MAC
	if got := m.Resolve("2600:1419:4600:a99::ae0", "d4:d6:df:e3:51:06"); got != "2600:1419:4600:a99::ae0" {
		t.Fatalf("external IPv6 must not map to router IPv4, got %q", got)
	}

	// 6) DNS A + AAAA correlation maps external IPv6 to its real IPv4
	m.Observe(&dissected{
		dnsDomain: "cdn.example.com",
		dnsV6:     []string{"2600:1419:4600:a99::ae0"},
	})
	m.Observe(&dissected{
		dnsDomain: "cdn.example.com",
		dnsV4:     []string{"23.54.10.20"},
	})
	if got := m.Resolve("2600:1419:4600:a99::ae0", "d4:d6:df:e3:51:06"); got != "23.54.10.20" {
		t.Fatalf("expected DNS A/AAAA correlation -> 23.54.10.20, got %q", got)
	}
}
