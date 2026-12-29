package main

import (
	"net"
	"testing"
)

func TestCompileCapFilter(t *testing.T) {
	dnsPkt := dissect(buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("8.8.8.8"), 17, buildUDP(55000, 53, make([]byte, 20)))), linkEthernet)
	httpsPkt := dissect(buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("140.82.121.6"), 6, buildTCP(50000, 443, 0x18, nil, []byte("hello")))), linkEthernet)
	quicPkt := dissect(buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("142.250.79.14"), 17, buildUDP(50001, 443, []byte{0xc0, 0, 0, 1}))), linkEthernet)
	sshPkt := dissect(buildEth([6]byte{1}, [6]byte{2}, 0x0800,
		buildIPv4(net.ParseIP("10.0.0.5"), net.ParseIP("10.0.0.1"), 6, buildTCP(40000, 22, 0x18, nil, []byte("SSH-2.0-OpenSSH")))), linkEthernet)

	arpBuf := make([]byte, 28)
	arpBuf[7] = 1
	copy(arpBuf[14:18], net.ParseIP("192.168.15.4").To4())
	copy(arpBuf[24:28], net.ParseIP("192.168.15.1").To4())
	arpPkt := dissect(buildEth([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2}, 0x0806, arpBuf), linkEthernet)

	pkts := []struct {
		name string
		d    *dissected
		size int
	}{
		{"dns", dnsPkt, 74},
		{"https", httpsPkt, 517},
		{"quic", quicPkt, 1250},
		{"ssh", sshPkt, 120},
		{"arp", arpPkt, 42},
	}

	cases := []struct {
		expr string
		want []string
	}{
		{"tcp port 443", []string{"https"}},
		{"udp port 443", []string{"quic"}},
		{"port 443", []string{"https", "quic"}},
		{"udp dst port 53", []string{"dns"}},
		{"host 10.0.0.5", []string{"ssh"}},
		{"net 192.168.15.0/24 and not arp", []string{"dns", "https", "quic"}},
		{"arp || dns", []string{"dns", "arp"}},
		{"not port 22 && (tcp || udp)", []string{"dns", "https", "quic"}},
		{"portrange 20-100", []string{"dns", "ssh"}},
		{"len > 500", []string{"https", "quic"}},
		{"greater 1000", []string{"quic"}},
		{"tcp.port == 443 || ip.src == 10.0.0.5", []string{"https", "ssh"}},
	}

	for _, tc := range cases {
		fn, err := compileCapFilter(tc.expr)
		if err != nil {
			t.Fatalf("compile %q failed: %v", tc.expr, err)
		}
		var got []string
		for _, p := range pkts {
			if fn(p.d, p.size) {
				got = append(got, p.name)
			}
		}
		if len(got) != len(tc.want) {
			t.Fatalf("filter %q: got %v, want %v", tc.expr, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("filter %q: got %v, want %v", tc.expr, got, tc.want)
			}
		}
	}

	badExprs := []string{"(tcp && udp", "host notanip", "port 99999", "portrange 443-80", "unknownproto"}
	for _, expr := range badExprs {
		if _, err := compileCapFilter(expr); err == nil {
			t.Fatalf("expected error for invalid filter %q", expr)
		}
	}
}
