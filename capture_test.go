package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type mockCapSource struct {
	ch       chan mockPkt
	done     chan struct{}
	closed   atomic.Bool
	interrup atomic.Bool
	drops    uint64
}

type mockPkt struct {
	data    []byte
	origLen int
	ts      time.Time
}

func newMockCapSource() *mockCapSource {
	return &mockCapSource{
		ch:   make(chan mockPkt, 256),
		done: make(chan struct{}),
	}
}

func (s *mockCapSource) Read(buf []byte) (int, int, time.Time, error) {
	select {
	case <-s.done:
		return 0, 0, time.Time{}, io.EOF
	case p := <-s.ch:
		n := copy(buf, p.data)
		return n, p.origLen, p.ts, nil
	case <-time.After(50 * time.Millisecond):
		return 0, 0, time.Time{}, nil
	}
}

func (s *mockCapSource) Stats() (capStats, bool) {
	return capStats{KernelDrop: s.drops}, true
}

func (s *mockCapSource) Interrupt() {
	if s.interrup.CompareAndSwap(false, true) {
		close(s.done)
	}
}

func (s *mockCapSource) Close() error {
	s.closed.Store(true)
	return nil
}

func TestCapMgrLifecycleAndPCAPExport(t *testing.T) {
	m := &capMgr{nextID: 1, base: 1}
	src := newMockCapSource()
	src.drops = 3

	ip4 := buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("192.168.15.1"), 17, buildUDP(5000, 5353, []byte("test")))
	pkt := make([]byte, 4+len(ip4))
	binary.LittleEndian.PutUint32(pkt[0:4], 2)
	copy(pkt[4:], ip4)
	ts := time.Date(2026, 12, 29, 10, 0, 0, 123000, time.UTC)

	m.mu.Lock()
	m.running = true
	m.src = src
	m.link = linkNull // DLT_NULL == 0! Must NOT be overwritten to DLT_EN10MB.
	m.hasLink = true
	m.iface = "mock0"
	m.engine = "mock"
	m.gen++
	m.wg.Add(1)
	m.mu.Unlock()
	go m.loop(src, linkNull, nil)

	src.ch <- mockPkt{data: pkt, origLen: len(pkt) + 100, ts: ts}
	time.Sleep(80 * time.Millisecond)

	poll := m.Poll(0)
	if poll["total"].(int) != 1 {
		t.Fatalf("expected 1 packet, got %v", poll["total"])
	}
	if poll["link"].(int) != linkNull {
		t.Fatalf("expected DLT_NULL (0), got %v", poll["link"])
	}
	if poll["kernel_dropped"].(uint64) != 3 {
		t.Fatalf("expected kernel_dropped=3, got %v", poll["kernel_dropped"])
	}

	// Verify PCAP export preserves DLT_NULL, timestamp, and orig_len
	rec := httptest.NewRecorder()
	m.WritePCAP(rec)
	raw := rec.Body.Bytes()
	if len(raw) < 24+16+len(pkt) {
		t.Fatalf("pcap too short: %d bytes", len(raw))
	}
	if magic := binary.LittleEndian.Uint32(raw[0:4]); magic != 0xa1b2c3d4 {
		t.Fatalf("bad pcap magic: 0x%x", magic)
	}
	if dlt := binary.LittleEndian.Uint32(raw[20:24]); dlt != linkNull {
		t.Fatalf("pcap DLT corrupted: got %d, want %d", dlt, linkNull)
	}
	if gotSec := binary.LittleEndian.Uint32(raw[24:28]); gotSec != uint32(ts.Unix()) {
		t.Fatalf("pcap timestamp sec mismatch: got %d, want %d", gotSec, ts.Unix())
	}
	if gotUsec := binary.LittleEndian.Uint32(raw[28:32]); gotUsec != 123 {
		t.Fatalf("pcap timestamp usec mismatch: got %d, want 123", gotUsec)
	}
	if incl := binary.LittleEndian.Uint32(raw[32:36]); incl != uint32(len(pkt)) {
		t.Fatalf("pcap incl_len mismatch: got %d, want %d", incl, len(pkt))
	}
	if orig := binary.LittleEndian.Uint32(raw[36:40]); orig != uint32(len(pkt)+100) {
		t.Fatalf("pcap orig_len mismatch: got %d, want %d", orig, len(pkt)+100)
	}

	// Clear must bump gen and empty buffer
	g0 := m.Gen()
	g1 := m.Clear()
	if g1 != g0+1 {
		t.Fatalf("expected gen bump %d -> %d, got %d", g0, g0+1, g1)
	}
	if p2 := m.Poll(0); p2["total"].(int) != 0 {
		t.Fatalf("expected 0 packets after clear, got %v", p2["total"])
	}

	// Stop must wait for Close() before returning
	m.Stop()
	if !src.closed.Load() {
		t.Fatalf("expected src.Close() to be called before Stop() returned")
	}
}

func TestCapMgrNativeFilterDiscardsNonMatching(t *testing.T) {
	m := &capMgr{nextID: 1, base: 1}
	src := newMockCapSource()
	fn, err := compileCapFilter("tcp port 443")
	if err != nil {
		t.Fatalf("compileCapFilter failed: %v", err)
	}

	m.mu.Lock()
	m.running = true
	m.src = src
	m.link = linkEthernet
	m.hasLink = true
	m.iface = "mock0"
	m.engine = "ndis_etw"
	m.gen++
	m.wg.Add(1)
	m.mu.Unlock()
	go m.loop(src, linkEthernet, fn)

	dnsEth := buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("8.8.8.8"), 17, buildUDP(55000, 53, make([]byte, 20))))
	httpsEth := buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("140.82.121.6"), 6, buildTCP(50000, 443, 0x18, nil, []byte("hi"))))

	src.ch <- mockPkt{data: dnsEth, origLen: len(dnsEth), ts: time.Now()}
	src.ch <- mockPkt{data: httpsEth, origLen: len(httpsEth), ts: time.Now()}
	time.Sleep(80 * time.Millisecond)

	poll := m.Poll(0)
	if poll["total"].(int) != 1 {
		t.Fatalf("expected 1 filtered packet (tcp port 443), got %v", poll["total"])
	}
	m.Stop()
}

func TestHTTPEndpointsDoNotTriggerScan(t *testing.T) {
	app := &App{dir: t.TempDir(), oui: newOUI("")}

	endpoints := []string{
		"/api?action=capture_ifaces",
		"/api?action=capture_poll&since=0",
		"/api?action=traffic",
		"/api?action=all_device_traffic",
		"/api?action=device_traffic&ip=192.168.15.4",
		"/api?action=portscan_status",
		"/api?action=list_rooms",
	}
	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		w := httptest.NewRecorder()
		app.api(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s returned HTTP %d", ep, w.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s returned invalid JSON: %v (%s)", ep, err, w.Body.String())
		}
		if _, hasNet := body["network"]; hasNet {
			t.Fatalf("%s unexpectedly triggered runScan!", ep)
		}
	}

	// PCAP export returns valid header even when empty
	req := httptest.NewRequest(http.MethodGet, "/api?action=capture_pcap", nil)
	w := httptest.NewRecorder()
	app.api(w, req)
	if w.Body.Len() != 24 || binary.LittleEndian.Uint32(w.Body.Bytes()[0:4]) != 0xa1b2c3d4 {
		t.Fatalf("empty pcap export invalid: len=%d", w.Body.Len())
	}
}
