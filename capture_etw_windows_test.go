//go:build windows && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"unsafe"
)

func TestETWWin32ABISizes(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"wnodeHeader", unsafe.Sizeof(wnodeHeader{}), 48},
		{"eventTraceProperties", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"eventTraceHeader", unsafe.Sizeof(eventTraceHeader{}), 48},
		{"eventTrace", unsafe.Sizeof(eventTrace{}), 88},
		{"etwSystemTime", unsafe.Sizeof(etwSystemTime{}), 16},
		{"timeZoneInformation", unsafe.Sizeof(timeZoneInformation{}), 172},
		{"traceLogfileHeader", unsafe.Sizeof(traceLogfileHeader{}), 280},
		{"eventTraceLogfileW", unsafe.Sizeof(eventTraceLogfileW{}), 448},
		{"eventDescriptor", unsafe.Sizeof(eventDescriptor{}), 16},
		{"eventHeader", unsafe.Sizeof(eventHeader{}), 80},
		{"eventRecord", unsafe.Sizeof(eventRecord{}), 112},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Fatalf("%s size = %d, want %d (Win32 x64 ABI)", c.name, c.got, c.want)
		}
	}
}

func makeNDIS1001UD(miniportIf, lowerIf uint32, frag []byte) []byte {
	out := make([]byte, 12+len(frag))
	binary.LittleEndian.PutUint32(out[0:4], miniportIf)
	binary.LittleEndian.PutUint32(out[4:8], lowerIf)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(frag)))
	copy(out[12:], frag)
	return out
}

func TestParseNDIS1001SingleMultiAndTunnel(t *testing.T) {
	ip4 := buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("1.1.1.1"), 17, buildUDP(50000, 53, []byte("dns")))
	eth := buildEth([6]byte{1, 2, 3, 4, 5, 6}, [6]byte{6, 5, 4, 3, 2, 1}, 0x0800, ip4)

	var reasm []byte
	var reasmIf uint32
	var reasmTun bool

	// Single-fragment Ethernet packet on matching interface
	ud := makeNDIS1001UD(7, 7, eth)
	got, ok := parseNDIS1001Event(ud, ndisKwPacketStart|ndisKwPacketEnd, 7, &reasm, &reasmIf, &reasmTun)
	if !ok || !bytes.Equal(got, eth) {
		t.Fatalf("single fragment failed: ok=%v len=%d", ok, len(got))
	}

	// Non-matching interface must be filtered out
	if _, ok := parseNDIS1001Event(ud, ndisKwPacketStart|ndisKwPacketEnd, 99, &reasm, &reasmIf, &reasmTun); ok {
		t.Fatalf("expected non-matching interface to be filtered")
	}

	// Multi-fragment reassembly (Start -> middle -> End)
	part1, part2, part3 := eth[:14], eth[14:30], eth[30:]
	if _, ok := parseNDIS1001Event(makeNDIS1001UD(7, 7, part1), ndisKwPacketStart, 0, &reasm, &reasmIf, &reasmTun); ok {
		t.Fatalf("unexpected complete frame on Start fragment")
	}
	if _, ok := parseNDIS1001Event(makeNDIS1001UD(7, 7, part2), 0, 0, &reasm, &reasmIf, &reasmTun); ok {
		t.Fatalf("unexpected complete frame on middle fragment")
	}
	got2, ok := parseNDIS1001Event(makeNDIS1001UD(7, 7, part3), ndisKwPacketEnd, 0, &reasm, &reasmIf, &reasmTun)
	if !ok || !bytes.Equal(got2, eth) {
		t.Fatalf("multi-fragment reassembly mismatch: ok=%v len=%d want=%d", ok, len(got2), len(eth))
	}

	// Tunnel packet wrapped into synthetic Ethernet II frame
	gotTun, ok := parseNDIS1001Event(makeNDIS1001UD(12, 12, ip4), ndisKwTunnel|ndisKwPacketStart|ndisKwPacketEnd, 12, &reasm, &reasmIf, &reasmTun)
	if !ok || len(gotTun) != 14+len(ip4) || binary.BigEndian.Uint16(gotTun[12:14]) != 0x0800 {
		t.Fatalf("tunnel wrap failed: ok=%v len=%d", ok, len(gotTun))
	}
	d := dissect(gotTun, linkEthernet)
	if d.src != "192.168.15.4" || d.dst != "1.1.1.1" {
		t.Fatalf("wrapped tunnel dissect failed: %+v", d)
	}
}
