package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func buildEth(dst, src [6]byte, et uint16, payload []byte) []byte {
	out := make([]byte, 14+len(payload))
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])
	binary.BigEndian.PutUint16(out[12:14], et)
	copy(out[14:], payload)
	return out
}

func buildIPv4(src, dst net.IP, proto byte, payload []byte) []byte {
	hdr := make([]byte, 20+len(payload))
	hdr[0] = 0x45 // v4, IHL=5
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(hdr)))
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], src.To4())
	copy(hdr[16:20], dst.To4())
	copy(hdr[20:], payload)
	return hdr
}

func buildIPv6(src, dst net.IP, nh byte, payload []byte) []byte {
	hdr := make([]byte, 40+len(payload))
	hdr[0] = 0x60 // v6
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload)))
	hdr[6] = nh
	hdr[7] = 64
	copy(hdr[8:24], src.To16())
	copy(hdr[24:40], dst.To16())
	copy(hdr[40:], payload)
	return hdr
}

func buildTCP(sp, dp uint16, flags byte, opts []byte, payload []byte) []byte {
	pad := (4 - (len(opts) % 4)) % 4
	optLen := len(opts) + pad
	doff := 20 + optLen
	b := make([]byte, doff+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sp)
	binary.BigEndian.PutUint16(b[2:4], dp)
	binary.BigEndian.PutUint32(b[4:8], 100)
	binary.BigEndian.PutUint32(b[8:12], 200)
	b[12] = byte((doff / 4) << 4)
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:16], 64240)
	copy(b[20:], opts)
	copy(b[doff:], payload)
	return b
}

func buildUDP(sp, dp uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sp)
	binary.BigEndian.PutUint16(b[2:4], dp)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

func hasLayer(d *dissected, prefix string) bool {
	for _, l := range d.layers {
		if strings.HasPrefix(l.Title, prefix) {
			return true
		}
	}
	return false
}

func layersContain(d *dissected, substr string) bool {
	for _, l := range d.layers {
		for _, ln := range l.Lines {
			if strings.Contains(ln, substr) {
				return true
			}
		}
	}
	return false
}

func TestDissectEthIPv4TCPHTTP(t *testing.T) {
	httpReq := []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\nhello=world")
	opts := []byte{2, 4, 0x05, 0xb4, 3, 3, 7, 4, 2} // MSS=1460, WScale=7, SACK-Permitted
	tcp := buildTCP(54321, 80, 0x18, opts, httpReq)
	ip := buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("93.184.216.34"), 6, tcp)
	frame := buildEth([6]byte{1, 2, 3, 4, 5, 6}, [6]byte{6, 5, 4, 3, 2, 1}, 0x0800, ip)

	d := dissect(frame, linkEthernet)
	if d.proto != "HTTP" {
		t.Fatalf("expected HTTP, got %s", d.proto)
	}
	if d.src != "192.168.15.4" || d.dst != "93.184.216.34" || d.sp != 54321 || d.dp != 80 {
		t.Fatalf("unexpected addresses/ports: %s:%d -> %s:%d", d.src, d.sp, d.dst, d.dp)
	}
	if !strings.Contains(d.info, "example.com") {
		t.Fatalf("expected Host in info, got %q", d.info)
	}
	if !layersContain(d, "MSS=1460") || !layersContain(d, "WScale=7") || !layersContain(d, "SACK-Permitted") {
		t.Fatalf("TCP options missing in layers: %+v", d.layers)
	}
	if !layersContain(d, "hello=world") {
		t.Fatalf("HTTP body preview missing in layers")
	}
}

func TestDissectVLANTLSSNI(t *testing.T) {
	sniHost := "api.github.com"
	// Minimal TLS ClientHello with SNI extension
	sniExt := make([]byte, 0, 9+len(sniHost))
	sniExt = append(sniExt, 0x00, 0x00) // type = server_name
	sniExt = append(sniExt, 0x00, byte(5+len(sniHost)))
	sniExt = append(sniExt, 0x00, byte(3+len(sniHost)))
	sniExt = append(sniExt, 0x00) // host_name
	sniExt = append(sniExt, 0x00, byte(len(sniHost)))
	sniExt = append(sniExt, sniHost...)

	ch := make([]byte, 0, 128)
	ch = append(ch, 0x16, 0x03, 0x03, 0x00, 0x00) // TLS record header (len filled later)
	ch = append(ch, 0x01, 0x00, 0x00, 0x00)       // Handshake ClientHello
	ch = append(ch, 0x03, 0x03)                   // version TLS 1.2
	ch = append(ch, make([]byte, 32)...)          // random
	ch = append(ch, 0x00)                         // session id len
	ch = append(ch, 0x00, 0x02, 0x13, 0x01)       // cipher suites
	ch = append(ch, 0x01, 0x00)                   // compression
	ch = append(ch, 0x00, byte(len(sniExt)))      // extensions len
	ch = append(ch, sniExt...)
	binary.BigEndian.PutUint16(ch[3:5], uint16(len(ch)-5))

	tcp := buildTCP(50000, 443, 0x18, nil, ch)
	ip := buildIPv4(net.ParseIP("10.0.0.2"), net.ParseIP("140.82.121.6"), 6, tcp)
	vlan := make([]byte, 4+len(ip))
	binary.BigEndian.PutUint16(vlan[0:2], 100) // VLAN ID 100
	binary.BigEndian.PutUint16(vlan[2:4], 0x0800)
	copy(vlan[4:], ip)
	frame := buildEth([6]byte{0, 1, 2, 3, 4, 5}, [6]byte{5, 4, 3, 2, 1, 0}, 0x8100, vlan)

	d := dissect(frame, linkEthernet)
	if d.proto != "TLS" {
		t.Fatalf("expected TLS, got %s", d.proto)
	}
	if !strings.Contains(d.info, sniHost) {
		t.Fatalf("expected SNI %s in info, got %q", sniHost, d.info)
	}
	if !hasLayer(d, "802.1Q VLAN") || !layersContain(d, "ID: 100") {
		t.Fatalf("VLAN layer missing: %+v", d.layers)
	}
}

func TestDissectARP(t *testing.T) {
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 1) // Request
	copy(arp[8:14], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(arp[14:18], net.ParseIP("192.168.15.4").To4())
	copy(arp[24:28], net.ParseIP("192.168.15.1").To4())
	frame := buildEth([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, 0x0806, arp)

	d := dissect(frame, linkEthernet)
	if d.proto != "ARP" || d.src != "192.168.15.4" || d.dst != "192.168.15.1" {
		t.Fatalf("unexpected ARP decode: %+v", d)
	}
}

func TestDissectDNSQueryAndResponse(t *testing.T) {
	// Query for google.com A
	q := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	dq := dissect(buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("1.1.1.1"), 17, buildUDP(55555, 53, q)), linkRaw)
	if dq.proto != "DNS" || dq.dnsQ != "google.com" {
		t.Fatalf("unexpected DNS query: proto=%s dnsQ=%q", dq.proto, dq.dnsQ)
	}

	// Response with compression pointer, A, MX and TXT answers
	r := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(r[2:4], 0x8180) // QR + RD + RA, NOERROR
	binary.BigEndian.PutUint16(r[6:8], 3)      // 3 answers
	// Answer 1: A 142.250.79.14
	r = append(r, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 142, 250, 79, 14)
	// Answer 2: MX 10 mail.google.com (using compression pointer)
	mxData := []byte{0x00, 10, 4, 'm', 'a', 'i', 'l', 0xc0, 0x0c}
	r = append(r, 0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, byte(len(mxData)))
	r = append(r, mxData...)
	// Answer 3: TXT "v=spf1"
	txtData := []byte{6, 'v', '=', 's', 'p', 'f', '1'}
	r = append(r, 0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, byte(len(txtData)))
	r = append(r, txtData...)

	dr := dissect(buildIPv4(net.ParseIP("1.1.1.1"), net.ParseIP("192.168.15.4"), 17, buildUDP(53, 55555, r)), linkRaw)
	if !strings.Contains(dr.info, "142.250.79.14") || !strings.Contains(dr.info, "MX 10 mail.google.com") || !strings.Contains(dr.info, "v=spf1") {
		t.Fatalf("missing DNS answers in info: %q", dr.info)
	}
	if !layersContain(dr, "RCODE: NOERROR") {
		t.Fatalf("missing RCODE in DNS layer: %+v", dr.layers)
	}
}

func TestDissectDHCPAndICMPAndIPv6(t *testing.T) {
	// DHCP Discover
	dhcp := make([]byte, 244)
	dhcp[0] = 1
	binary.BigEndian.PutUint32(dhcp[4:8], 0xdeadbeef)
	copy(dhcp[28:34], []byte{1, 2, 3, 4, 5, 6})
	dhcp[240], dhcp[241], dhcp[242], dhcp[243] = 53, 1, 1, 255
	dd := dissect(buildIPv4(net.ParseIP("0.0.0.0"), net.ParseIP("255.255.255.255"), 17, buildUDP(68, 67, dhcp)), linkRaw)
	if dd.proto != "DHCP" || !strings.Contains(dd.info, "Discover") {
		t.Fatalf("unexpected DHCP: %+v", dd)
	}

	// ICMP Echo request with payload
	icmp := make([]byte, 16)
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:6], 0x1234)
	binary.BigEndian.PutUint16(icmp[6:8], 7)
	copy(icmp[8:], []byte("PINGDATA"))
	di := dissect(buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("8.8.8.8"), 1, icmp), linkRaw)
	if di.proto != "ICMP" || !strings.Contains(di.info, "Echo request") || !layersContain(di, "PINGDATA") {
		t.Fatalf("unexpected ICMP: proto=%s info=%q layers=%+v", di.proto, di.info, di.layers)
	}

	// IPv6 ICMPv6
	i6 := []byte{128, 0, 0, 0, 0, 1, 0, 1}
	v6 := buildIPv6(net.ParseIP("::1"), net.ParseIP("::1"), 58, i6)
	d6 := dissect(v6, linkRaw)
	if d6.proto != "ICMPv6" || d6.info != "Echo request" {
		t.Fatalf("unexpected ICMPv6: %+v", d6)
	}
}

func TestDissectLinkTypes(t *testing.T) {
	ip4 := buildIPv4(net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"), 17, buildUDP(1234, 5678, []byte("hello-loop")))
	ip6 := buildIPv6(net.ParseIP("::1"), net.ParseIP("::1"), 58, []byte{128, 0, 0, 0})

	// DLT_NULL (little-endian AF)
	n4 := make([]byte, 4+len(ip4))
	binary.LittleEndian.PutUint32(n4[0:4], 2)
	copy(n4[4:], ip4)
	if d := dissect(n4, linkNull); d.proto != "UDP" || !hasLayer(d, "Loopback (DLT_NULL)") || !layersContain(d, "hello-loop") {
		t.Fatalf("DLT_NULL IPv4 failed: %+v", d)
	}

	n6 := make([]byte, 4+len(ip6))
	binary.LittleEndian.PutUint32(n6[0:4], 23) // Windows AF_INET6
	copy(n6[4:], ip6)
	if d := dissect(n6, linkNull); d.proto != "ICMPv6" {
		t.Fatalf("DLT_NULL IPv6 failed: %+v", d)
	}

	// DLT_LOOP (big-endian AF)
	lp := make([]byte, 4+len(ip4))
	binary.BigEndian.PutUint32(lp[0:4], 2)
	copy(lp[4:], ip4)
	if d := dissect(lp, linkLoop); d.proto != "UDP" || !hasLayer(d, "Loopback (DLT_LOOP)") {
		t.Fatalf("DLT_LOOP failed: %+v", d)
	}

	// DLT_LINUX_SLL (16-byte header)
	sll := make([]byte, 16+len(ip4))
	binary.BigEndian.PutUint16(sll[14:16], 0x0800)
	copy(sll[16:], ip4)
	if d := dissect(sll, linkLinuxSLL); d.proto != "UDP" || !hasLayer(d, "Linux cooked capture (SLL)") {
		t.Fatalf("DLT_LINUX_SLL failed: %+v", d)
	}

	// DLT_LINUX_SLL2 (20-byte header)
	sll2 := make([]byte, 20+len(ip4))
	binary.BigEndian.PutUint16(sll2[0:2], 0x0800)
	copy(sll2[20:], ip4)
	if d := dissect(sll2, linkLinuxSLL2); d.proto != "UDP" || !hasLayer(d, "Linux cooked capture v2 (SLL2)") {
		t.Fatalf("DLT_LINUX_SLL2 failed: %+v", d)
	}
}

func TestDissectSMBAndSTUN(t *testing.T) {
	smbPayload := append([]byte{0x00, 0x00, 0x00, 0x08, 0xfe, 'S', 'M', 'B'}, make([]byte, 12)...)
	tcp := buildTCP(50123, 445, 0x18, nil, smbPayload)
	ds := dissect(buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("192.168.15.10"), 6, tcp), linkRaw)
	if ds.proto != "SMB" || !strings.Contains(ds.info, "SMB2/3") {
		t.Fatalf("unexpected SMB: %+v", ds)
	}

	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun[0:2], 0x0001)
	binary.BigEndian.PutUint32(stun[4:8], 0x2112a442)
	du := dissect(buildIPv4(net.ParseIP("192.168.15.4"), net.ParseIP("74.125.250.129"), 17, buildUDP(50000, 19302, stun)), linkRaw)
	if du.proto != "STUN" {
		t.Fatalf("expected STUN, got %s", du.proto)
	}
}
