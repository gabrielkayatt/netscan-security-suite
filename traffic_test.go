package main

import "testing"

func TestTrafficNoDoubleCountingAndLANFilter(t *testing.T) {
	resetTraffic()
	defer resetTraffic()

	// LAN -> LAN packet (1000 bytes)
	recordTraffic("192.168.15.4", "192.168.15.1", 1000)
	// Internet -> LAN packet (500 bytes)
	recordTraffic("8.8.8.8", "192.168.15.4", 500)

	list, totalRx, totalTx, totalBytes := snapshotTraffic(true)
	if totalBytes != 1500 {
		t.Fatalf("expected totalBytes=1500 (no double count), got %d", totalBytes)
	}
	if totalRx != 1500 || totalTx != 1000 {
		t.Fatalf("unexpected totalRx=%d totalTx=%d", totalRx, totalTx)
	}
	// External IP 8.8.8.8 should be excluded when LAN devices exist.
	for _, d := range list {
		if d.IP == "8.8.8.8" {
			t.Fatalf("external IP 8.8.8.8 should not pollute LAN traffic chart")
		}
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 LAN devices, got %d", len(list))
	}

	resetTraffic()
	_, _, _, totalAfter := snapshotTraffic(true)
	if totalAfter != 0 {
		t.Fatalf("expected 0 after resetTraffic, got %d", totalAfter)
	}
}
