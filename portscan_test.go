package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestScanPortsExContextCancelIsFast(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var stop atomic.Bool
	ports := make([]portInfo, 0, 100)
	for p := 1; p <= 100; p++ {
		ports = append(ports, portInfo{Port: p, Name: "Test"})
	}
	start := time.Now()
	go func() {
		time.Sleep(40 * time.Millisecond)
		stop.Store(true)
		cancel()
	}()
	// 192.0.2.1 (TEST-NET-1) drops/times out cleanly.
	scanPortsEx([]string{"192.0.2.1"}, ports, scanOpts{
		Ctx:     ctx,
		Workers: 50,
		Timeout: 3 * time.Second,
		Stop:    &stop,
	})
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("expected fast cancellation (<1.2s), took %v", elapsed)
	}
}
