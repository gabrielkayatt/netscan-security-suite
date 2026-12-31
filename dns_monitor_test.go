package main

import "testing"

func TestDNSFlushAccumulatesAcrossRestarts(t *testing.T) {
	app := &App{dir: t.TempDir(), oui: newOUI("")}

	// Reset global dnsMap state for test isolation.
	dnsMu.Lock()
	dnsMap = map[string]map[string]*SiteVisit{}
	dnsTotal = 0
	dnsMu.Unlock()

	recordQuery("192.168.15.4", "example.com")
	recordQuery("192.168.15.4", "example.com")
	flushDNS(app)

	// Simulate app restart (in-memory dnsMap cleared, SQLite preserved).
	dnsMu.Lock()
	dnsMap = map[string]map[string]*SiteVisit{}
	dnsTotal = 0
	dnsMu.Unlock()

	recordQuery("192.168.15.4", "example.com")
	flushDNS(app)

	res := app.siteLog("192.168.15.4", "")
	if len(res.Sites) != 1 {
		t.Fatalf("expected 1 site entry, got %d", len(res.Sites))
	}
	if res.Sites[0].Count != 3 {
		t.Fatalf("expected accumulated count=3 across restart, got %d", res.Sites[0].Count)
	}
}
