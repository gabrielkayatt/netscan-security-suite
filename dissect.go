package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

type Layer struct {
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

type dissected struct {
	src, dst       string
	rawSrc, rawDst string // endereços originais antes da resolução automática IPv4
	ethSrc, ethDst string
	sp, dp         int
	chain          []string
	proto          string
	info           string
	layers         []Layer
	dnsQ           string   // domínio perguntado (só em consultas DNS)
	dnsDomain      string   // domínio em respostas DNS (para correlação A <-> AAAA)
	dnsV4          []string // registros A vistos na resposta DNS
	dnsV6          []string // registros AAAA vistos na resposta DNS
	host           string   // HTTP Host ou TLS SNI
	hasApp         bool     // evita duplicar camada genérica de payload quando o app já mostrou tudo
}

func (d *dissected) add(title string, lines ...string) {
	d.layers = append(d.layers, Layer{Title: title, Lines: lines})
}
func (d *dissected) push(name string) { d.chain = append(d.chain, name) }

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

func macStr(b []byte) string { return net.HardwareAddr(b).String() }

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '.'
		}
		return r
	}, s)
}

func payloadPreview(p []byte, maxLen int) string {
	if len(p) > maxLen {
		p = p[:maxLen]
	}
	return printable(string(p))
}

func (d *dissected) addPayloadLayer(p []byte) {
	if len(p) == 0 || d.hasApp {
		return
	}
	preview := payloadPreview(p, 256)
	title := fmt.Sprintf("Payload / Dados (%d bytes)", len(p))
	lines := []string{fmt.Sprintf("Tamanho: %d bytes", len(p))}
	if preview != "" {
		lines = append(lines, "ASCII: "+preview)
		if len(p) > 256 {
			lines = append(lines, fmt.Sprintf("(... +%d bytes omitidos; veja o painel Hex abaixo)", len(p)-256))
		}
	}
	d.add(title, lines...)
}

func dltName(link int) string {
	switch link {
	case linkNull:
		return "DLT_NULL (BSD/Npcap Loopback)"
	case linkEthernet:
		return "DLT_EN10MB (Ethernet)"
	case linkRaw:
		return "DLT_RAW (Raw IP)"
	case linkLoop:
		return "DLT_LOOP (OpenBSD Loopback)"
	case linkLinuxSLL:
		return "DLT_LINUX_SLL (Linux Cooked v1)"
	case linkLinuxSLL2:
		return "DLT_LINUX_SLL2 (Linux Cooked v2)"
	}
	return fmt.Sprintf("DLT_%d", link)
}

func ipProtoName(p byte) string {
	switch p {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 41:
		return "IPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 89:
		return "OSPF"
	case 132:
		return "SCTP"
	}
	return fmt.Sprintf("Proto %d", p)
}

func etherTypeName(et uint16) string {
	switch et {
	case 0x0800:
		return "IPv4"
	case 0x0806:
		return "ARP"
	case 0x8100:
		return "802.1Q VLAN"
	case 0x86dd:
		return "IPv6"
	case 0x8863:
		return "PPPoE Discovery"
	case 0x8864:
		return "PPPoE Session"
	case 0x888e:
		return "EAPOL (802.1X)"
	case 0x88a8:
		return "802.1ad QinQ"
	case 0x88cc:
		return "LLDP"
	}
	return fmt.Sprintf("0x%04x", et)
}

func loopAFtoEtherType(af uint32, firstPayload byte) uint16 {
	switch af {
	case 2:
		return 0x0800
	case 10, 24, 28, 30: // AF_INET6 em Linux/BSD/macOS/Windows
		return 0x86dd
	}
	if firstPayload>>4 == 6 {
		return 0x86dd
	}
	return 0x0800
}

func dissect(data []byte, link int) *dissected {
	d := &dissected{proto: "?"}
	if len(data) == 0 {
		d.info = "Frame vazio"
		return d
	}

	off := 0
	var etype uint16

	switch link {
	case linkNull: // DLT_NULL (4 bytes little-endian AF + pacote IP)
		if len(data) < 5 {
			d.info = "Frame Loopback truncado"
			return d
		}
		af := le32(data[0:4])
		etype = loopAFtoEtherType(af, data[4])
		d.push("null")
		d.add("Loopback (DLT_NULL)", fmt.Sprintf("Família: %d (%s)", af, etherTypeName(etype)))
		off = 4

	case linkLoop: // DLT_LOOP (4 bytes big-endian AF + pacote IP)
		if len(data) < 5 {
			d.info = "Frame Loopback truncado"
			return d
		}
		af := be32(data[0:4])
		etype = loopAFtoEtherType(af, data[4])
		d.push("loop")
		d.add("Loopback (DLT_LOOP)", fmt.Sprintf("Família: %d (%s)", af, etherTypeName(etype)))
		off = 4

	case linkEthernet:
		d.proto = "Ethernet"
		if len(data) < 14 {
			d.info = "Frame truncado"
			return d
		}
		dm, sm := macStr(data[0:6]), macStr(data[6:12])
		etype = be16(data[12:14])
		d.src, d.dst = sm, dm
		d.ethSrc, d.ethDst = strings.ToLower(sm), strings.ToLower(dm)
		d.push("eth")
		d.add("Ethernet II", "Destino: "+dm, "Origem: "+sm, fmt.Sprintf("Tipo: 0x%04x (%s)", etype, etherTypeName(etype)))
		off = 14
		// Suporta 802.1Q (0x8100) e 802.1ad QinQ (0x88a8), inclusive empilhados.
		for (etype == 0x8100 || etype == 0x88a8) && len(data) >= off+4 {
			tci := be16(data[off : off+2])
			nextET := be16(data[off+2 : off+4])
			label := "802.1Q VLAN"
			if etype == 0x88a8 {
				label = "802.1ad QinQ"
			}
			d.push("vlan")
			d.add(label, fmt.Sprintf("ID: %d", tci&0x0fff), fmt.Sprintf("Prioridade: %d", tci>>13), fmt.Sprintf("Tipo encapsulado: 0x%04x (%s)", nextET, etherTypeName(nextET)))
			etype = nextET
			off += 4
		}

	case linkLinuxSLL: // DLT_LINUX_SLL (16 bytes)
		if len(data) < 16 {
			d.info = "Frame SLL truncado"
			return d
		}
		pktType := be16(data[0:2])
		addrLen := int(be16(data[4:6]))
		if addrLen > 8 {
			addrLen = 8
		}
		etype = be16(data[14:16])
		src := ""
		if addrLen > 0 {
			src = macStr(data[6 : 6+addrLen])
			d.src = src
		}
		d.push("sll")
		lines := []string{fmt.Sprintf("Tipo de pacote: %d", pktType), fmt.Sprintf("Protocolo: 0x%04x (%s)", etype, etherTypeName(etype))}
		if src != "" {
			lines = append(lines, "Endereço origem: "+src)
		}
		d.add("Linux cooked capture (SLL)", lines...)
		off = 16

	case linkLinuxSLL2: // DLT_LINUX_SLL2 (20 bytes)
		if len(data) < 20 {
			d.info = "Frame SLL2 truncado"
			return d
		}
		etype = be16(data[0:2])
		ifIdx := be32(data[4:8])
		pktType := data[10]
		addrLen := int(data[11])
		if addrLen > 8 {
			addrLen = 8
		}
		src := ""
		if addrLen > 0 {
			src = macStr(data[12 : 12+addrLen])
			d.src = src
		}
		d.push("sll2")
		lines := []string{fmt.Sprintf("Interface index: %d", ifIdx), fmt.Sprintf("Tipo de pacote: %d", pktType), fmt.Sprintf("Protocolo: 0x%04x (%s)", etype, etherTypeName(etype))}
		if src != "" {
			lines = append(lines, "Endereço origem: "+src)
		}
		d.add("Linux cooked capture v2 (SLL2)", lines...)
		off = 20

	default: // linkRaw (101) ou outros pacotes IP crus
		if data[0]>>4 == 6 {
			etype = 0x86dd
		} else {
			etype = 0x0800
		}
	}

	payload := data[off:]
	switch etype {
	case 0x0800:
		d.ipv4(payload)
	case 0x86dd:
		d.ipv6(payload)
	case 0x0806:
		d.arp(payload)
	case 0x88cc:
		d.proto = "LLDP"
		d.push("lldp")
		d.info = fmt.Sprintf("Link Layer Discovery Protocol (%d bytes)", len(payload))
		d.add("LLDP", fmt.Sprintf("Dados: %d bytes", len(payload)))
	case 0x888e:
		d.proto = "EAPOL"
		d.push("eapol")
		d.info = fmt.Sprintf("802.1X Authentication (%d bytes)", len(payload))
		d.add("EAPOL (802.1X)", fmt.Sprintf("Dados: %d bytes", len(payload)))
	case 0x8863, 0x8864:
		d.proto = "PPPoE"
		d.push("pppoe")
		d.info = fmt.Sprintf("%s (%d bytes)", etherTypeName(etype), len(payload))
	default:
		d.info = fmt.Sprintf("EtherType 0x%04x (%d bytes)", etype, len(payload))
	}
	return d
}

func (d *dissected) arp(b []byte) {
	d.proto = "ARP"
	d.push("arp")
	if len(b) < 28 {
		d.info = "ARP truncado"
		return
	}
	op := be16(b[6:8])
	sm, sip := macStr(b[8:14]), net.IP(b[14:18]).String()
	tm, tip := macStr(b[18:24]), net.IP(b[24:28]).String()
	d.src, d.dst = sip, tip
	opName := "Desconhecido"
	switch op {
	case 1:
		opName = "Pedido"
		d.info = fmt.Sprintf("Quem tem %s? Diga a %s", tip, sip)
	case 2:
		opName = "Resposta"
		d.info = fmt.Sprintf("%s está em %s", sip, sm)
	default:
		d.info = fmt.Sprintf("ARP opcode %d", op)
	}
	d.add("Address Resolution Protocol",
		"Operação: "+opName,
		"MAC origem: "+sm, "IP origem: "+sip,
		"MAC destino: "+tm, "IP destino: "+tip)
}

func (d *dissected) ipv4(b []byte) {
	d.proto = "IPv4"
	d.push("ip")
	if len(b) < 20 {
		d.info = "Cabeçalho IPv4 truncado"
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || ihl > len(b) {
		d.info = "Cabeçalho IPv4 inválido"
		return
	}
	dscp := b[1] >> 2
	ecn := b[1] & 0x03
	tl := int(be16(b[2:4]))
	if tl < ihl || tl > len(b) {
		tl = len(b)
	}
	id := be16(b[4:6])
	fragField := be16(b[6:8])
	ttl, proto := b[8], b[9]
	csum := be16(b[10:12])
	src, dst := net.IP(b[12:16]).String(), net.IP(b[16:20]).String()
	d.src, d.dst = src, dst
	flags := []string{}
	if fragField&0x4000 != 0 {
		flags = append(flags, "DF")
	}
	if fragField&0x2000 != 0 {
		flags = append(flags, "MF")
	}
	flagStr := "nenhuma"
	if len(flags) > 0 {
		flagStr = strings.Join(flags, ", ")
	}
	d.add("Internet Protocol Version 4",
		"Origem: "+src, "Destino: "+dst,
		fmt.Sprintf("IHL: %d bytes", ihl),
		fmt.Sprintf("DSCP: %d  ECN: %d", dscp, ecn),
		fmt.Sprintf("Tamanho total: %d", tl),
		fmt.Sprintf("Identificação: 0x%04x", id),
		"Flags: "+flagStr,
		fmt.Sprintf("Offset de fragmento: %d", fragField&0x1fff),
		fmt.Sprintf("TTL: %d", ttl),
		fmt.Sprintf("Protocolo: %d (%s)", proto, ipProtoName(proto)),
		fmt.Sprintf("Checksum do cabeçalho: 0x%04x", csum))
	if fragField&0x1fff != 0 {
		d.proto = ipProtoName(proto)
		d.info = fmt.Sprintf("Fragmento IPv4 (offset %d)", (fragField&0x1fff)*8)
		return
	}
	d.transport(proto, b[ihl:tl])
}

func (d *dissected) ipv6(b []byte) {
	d.proto = "IPv6"
	d.push("ipv6")
	if len(b) < 40 {
		d.info = "Cabeçalho IPv6 truncado"
		return
	}
	vtcfl := be32(b[0:4])
	tc := (vtcfl >> 20) & 0xff
	flow := vtcfl & 0xfffff
	payloadLen := int(be16(b[4:6]))
	pl := 40 + payloadLen
	if pl > len(b) || pl < 40 {
		pl = len(b)
	}
	nh := b[6]
	src, dst := net.IP(b[8:24]).String(), net.IP(b[24:40]).String()
	d.src, d.dst = src, dst
	d.add("Internet Protocol Version 6",
		"Origem: "+src, "Destino: "+dst,
		fmt.Sprintf("Traffic Class: 0x%02x  Flow Label: 0x%05x", tc, flow),
		fmt.Sprintf("Tamanho do payload: %d bytes", payloadLen),
		fmt.Sprintf("Próximo cabeçalho: %d (%s)", nh, ipProtoName(nh)),
		fmt.Sprintf("Hop limit: %d", b[7]))
	off := 40
	for (nh == 0 || nh == 43 || nh == 60 || nh == 44) && off+8 <= pl {
		l := (int(b[off+1]) + 1) * 8
		if nh == 44 {
			l = 8
		}
		nh = b[off]
		off += l
	}
	if off > pl {
		off = pl
	}
	d.transport(nh, b[off:pl])
}

func (d *dissected) transport(proto byte, b []byte) {
	switch proto {
	case 6:
		d.tcp(b)
	case 17:
		d.udp(b)
	case 1:
		d.icmp(b)
	case 58:
		d.icmp6(b)
	case 2:
		d.proto = "IGMP"
		d.push("igmp")
		d.info = "Internet Group Management Protocol"
		if len(b) >= 8 {
			d.add("Internet Group Management Protocol",
				fmt.Sprintf("Tipo: 0x%02x", b[0]),
				"Grupo: "+net.IP(b[4:8]).String())
		}
	default:
		d.proto = ipProtoName(proto)
		d.info = fmt.Sprintf("%s (%d bytes)", d.proto, len(b))
		d.addPayloadLayer(b)
	}
}

func tcpFlags(f byte) string {
	names := []struct {
		bit  byte
		name string
	}{{0x02, "SYN"}, {0x10, "ACK"}, {0x01, "FIN"}, {0x04, "RST"}, {0x08, "PSH"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}}
	var out []string
	for _, n := range names {
		if f&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return strings.Join(out, ", ")
}

func parseTCPOptions(opt []byte) string {
	var parts []string
	for i := 0; i < len(opt); {
		kind := opt[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opt) {
			break
		}
		l := int(opt[i+1])
		if l < 2 || i+l > len(opt) {
			break
		}
		val := opt[i+2 : i+l]
		switch kind {
		case 2:
			if len(val) == 2 {
				parts = append(parts, fmt.Sprintf("MSS=%d", be16(val)))
			}
		case 3:
			if len(val) == 1 {
				parts = append(parts, fmt.Sprintf("WScale=%d", val[0]))
			}
		case 4:
			parts = append(parts, "SACK-Permitted")
		case 5:
			parts = append(parts, fmt.Sprintf("SACK(%dB)", len(val)))
		case 8:
			if len(val) == 8 {
				parts = append(parts, fmt.Sprintf("TSval=%d TSecr=%d", be32(val[0:4]), be32(val[4:8])))
			}
		default:
			parts = append(parts, fmt.Sprintf("Opt%d(%dB)", kind, len(val)))
		}
		i += l
	}
	return strings.Join(parts, ", ")
}

func (d *dissected) tcp(b []byte) {
	d.proto = "TCP"
	d.push("tcp")
	if len(b) < 20 {
		d.info = "Segmento TCP truncado"
		return
	}
	sp, dp := int(be16(b[0:2])), int(be16(b[2:4]))
	seq, ack := be32(b[4:8]), be32(b[8:12])
	doff := int(b[12]>>4) * 4
	if doff < 20 {
		doff = 20
	}
	if doff > len(b) {
		doff = len(b)
	}
	fl := b[13]
	win := be16(b[14:16])
	csum := be16(b[16:18])
	urg := be16(b[18:20])
	payload := b[doff:]
	d.sp, d.dp = sp, dp
	d.info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", sp, dp, tcpFlags(fl), seq, ack, win, len(payload))
	lines := []string{
		fmt.Sprintf("Porta de origem: %d", sp),
		fmt.Sprintf("Porta de destino: %d", dp),
		fmt.Sprintf("Seq: %d", seq),
		fmt.Sprintf("Ack: %d", ack),
		fmt.Sprintf("Tamanho do cabeçalho: %d bytes", doff),
		fmt.Sprintf("Flags: 0x%02x (%s)", fl, tcpFlags(fl)),
		fmt.Sprintf("Janela: %d", win),
		fmt.Sprintf("Checksum: 0x%04x", csum),
		fmt.Sprintf("Urgent Ptr: %d", urg),
		fmt.Sprintf("Dados: %d bytes", len(payload)),
	}
	if doff > 20 {
		if opts := parseTCPOptions(b[20:doff]); opts != "" {
			lines = append(lines, "Opções: "+opts)
		}
	}
	d.add("Transmission Control Protocol", lines...)
	if len(payload) > 0 {
		d.tcpApp(payload, sp, dp)
		d.addPayloadLayer(payload)
	}
}

func isHTTP(p []byte) bool {
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "HTTP/1."} {
		if bytes.HasPrefix(p, []byte(m)) {
			return true
		}
	}
	return false
}

func (d *dissected) tcpApp(p []byte, sp, dp int) {
	hasPort := func(port int) bool { return sp == port || dp == port }

	if hasPort(53) && len(p) > 14 {
		d.dns(p[2:], "DNS")
		d.hasApp = true
		return
	}
	if isHTTP(p) {
		d.proto = "HTTP"
		d.push("http")
		d.hasApp = true
		sample := string(p[:min(len(p), 4096)])
		headerPart, bodyPart, hasBody := strings.Cut(sample, "\r\n\r\n")
		lines := strings.Split(headerPart, "\r\n")
		first := printable(lines[0])
		if len(first) > 140 {
			first = first[:140]
		}
		var host string
		var out []string
		for _, l := range lines {
			if l == "" || len(out) >= 24 {
				break
			}
			clean := printable(l)
			out = append(out, clean)
			if host == "" && len(clean) > 6 && strings.EqualFold(clean[:5], "host:") {
				host = strings.TrimSpace(clean[5:])
			}
		}
		if host != "" && !strings.Contains(first, host) {
			d.info = first + " (" + host + ")"
		} else {
			d.info = first
		}
		if host != "" {
			d.host = host
		}
		if hasBody && len(bodyPart) > 0 {
			bp := printable(bodyPart[:min(len(bodyPart), 200)])
			out = append(out, "Corpo (preview): "+bp)
		}
		d.add("Hypertext Transfer Protocol", out...)
		return
	}
	if len(p) >= 6 && p[0] >= 0x14 && p[0] <= 0x17 && p[1] == 3 && p[2] <= 4 {
		d.proto = "TLS"
		d.push("tls")
		d.hasApp = true
		ver := map[uint16]string{0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}[be16(p[1:3])]
		recLen := int(be16(p[3:5]))
		kind := map[byte]string{0x14: "Change Cipher Spec", 0x15: "Alert", 0x16: "Handshake", 0x17: "Application Data"}[p[0]]
		d.info = kind
		lines := []string{
			"Tipo de registo: " + kind,
			"Versão: " + ver,
			fmt.Sprintf("Comprimento do registo: %d bytes", recLen),
		}
		if p[0] == 0x16 {
			hs := map[byte]string{
				1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket",
				11: "Certificate", 12: "Server Key Exchange", 14: "Server Hello Done",
				16: "Client Key Exchange", 20: "Finished",
			}[p[5]]
			if hs != "" {
				d.info = hs
				lines = append(lines, "Handshake: "+hs)
			}
			if p[5] == 1 {
				if sni := parseSNI(p); sni != "" {
					d.info += " (SNI: " + sni + ")"
					d.host = sni
					lines = append(lines, "Server Name (SNI): "+sni)
				}
			}
		}
		d.add("Transport Layer Security", lines...)
		return
	}
	if bytes.HasPrefix(p, []byte("SSH-")) {
		d.proto = "SSH"
		d.push("ssh")
		d.hasApp = true
		line := printable(strings.SplitN(string(p[:min(len(p), 100)]), "\n", 2)[0])
		d.info = line
		d.add("SSH", line)
		return
	}
	// SMBv1 (\xffSMB) ou SMBv2/v3 (\xfeSMB) com prefixo NetBIOS de 4 bytes.
	smb := p
	if len(p) >= 8 && p[0] == 0x00 && (bytes.Equal(p[4:8], []byte{0xff, 'S', 'M', 'B'}) || bytes.Equal(p[4:8], []byte{0xfe, 'S', 'M', 'B'})) {
		smb = p[4:]
	}
	if len(smb) >= 4 && (bytes.Equal(smb[0:4], []byte{0xff, 'S', 'M', 'B'}) || bytes.Equal(smb[0:4], []byte{0xfe, 'S', 'M', 'B'})) {
		d.proto = "SMB"
		d.push("smb")
		d.hasApp = true
		ver := "SMBv1"
		if smb[0] == 0xfe {
			ver = "SMB2/3"
		}
		d.info = fmt.Sprintf("%s (%d bytes)", ver, len(smb))
		d.add("Server Message Block", "Versão: "+ver, fmt.Sprintf("Tamanho: %d bytes", len(smb)))
		return
	}
	// Protocolos de texto em portas bem conhecidas.
	firstLine := printable(strings.TrimSpace(strings.SplitN(string(p[:min(len(p), 120)]), "\n", 2)[0]))
	switch {
	case hasPort(21):
		d.proto = "FTP"
		d.push("ftp")
		d.hasApp = true
		d.info = firstLine
		d.add("File Transfer Protocol", firstLine)
	case hasPort(25) || hasPort(587):
		d.proto = "SMTP"
		d.push("smtp")
		d.hasApp = true
		d.info = firstLine
		d.add("Simple Mail Transfer Protocol", firstLine)
	case hasPort(110):
		d.proto = "POP3"
		d.push("pop3")
		d.hasApp = true
		d.info = firstLine
		d.add("POP3", firstLine)
	case hasPort(143):
		d.proto = "IMAP"
		d.push("imap")
		d.hasApp = true
		d.info = firstLine
		d.add("IMAP", firstLine)
	case hasPort(23):
		d.proto = "Telnet"
		d.push("telnet")
		d.info = fmt.Sprintf("Telnet %d → %d (%d bytes)", sp, dp, len(p))
	}
}

func parseSNI(rec []byte) string {
	if len(rec) < 43 || rec[0] != 0x16 || rec[5] != 0x01 {
		return ""
	}
	p := 5 + 4 + 2 + 32 // registo + cabeçalho handshake + versão + random
	if p >= len(rec) {
		return ""
	}
	p += 1 + int(rec[p]) // session id
	if p+2 > len(rec) {
		return ""
	}
	p += 2 + int(be16(rec[p:])) // cipher suites
	if p >= len(rec) {
		return ""
	}
	p += 1 + int(rec[p]) // compression
	if p+2 > len(rec) {
		return ""
	}
	extEnd := p + 2 + int(be16(rec[p:]))
	p += 2
	if extEnd > len(rec) {
		extEnd = len(rec)
	}
	for p+4 <= extEnd {
		t, l := be16(rec[p:]), int(be16(rec[p+2:]))
		p += 4
		if p+l > extEnd {
			return ""
		}
		if t == 0 && l >= 5 {
			nl := int(be16(rec[p+3:]))
			if 5+nl <= l {
				return printable(string(rec[p+5 : p+5+nl]))
			}
			return ""
		}
		p += l
	}
	return ""
}

func (d *dissected) udp(b []byte) {
	d.proto = "UDP"
	d.push("udp")
	if len(b) < 8 {
		d.info = "Datagrama UDP truncado"
		return
	}
	sp, dp := int(be16(b[0:2])), int(be16(b[2:4]))
	ln := int(be16(b[4:6]))
	csum := be16(b[6:8])
	payload := b[8:]
	if ln >= 8 && ln-8 < len(payload) {
		payload = payload[:ln-8]
	}
	d.sp, d.dp = sp, dp
	d.info = fmt.Sprintf("%d → %d Len=%d", sp, dp, len(payload))
	d.add("User Datagram Protocol",
		fmt.Sprintf("Porta de origem: %d", sp),
		fmt.Sprintf("Porta de destino: %d", dp),
		fmt.Sprintf("Tamanho: %d bytes (dados: %d)", ln, len(payload)),
		fmt.Sprintf("Checksum: 0x%04x", csum))

	has := func(p int) bool { return sp == p || dp == p }
	switch {
	case has(53):
		d.dns(payload, "DNS")
		d.hasApp = true
	case has(5353):
		d.dns(payload, "MDNS")
		d.hasApp = true
	case has(5355):
		d.dns(payload, "LLMNR")
		d.hasApp = true
	case has(67) || has(68):
		d.dhcp(payload)
	case has(123):
		d.proto = "NTP"
		d.push("ntp")
	case has(137):
		d.proto = "NBNS"
		d.push("nbns")
	case has(138):
		d.proto = "NBDS"
		d.push("nbds")
	case has(1900):
		d.proto = "SSDP"
		d.push("ssdp")
		if len(payload) > 0 {
			d.info = printable(strings.SplitN(string(payload[:min(len(payload), 120)]), "\r\n", 2)[0])
		}
	case len(payload) >= 20 && be32(payload[4:8]) == 0x2112a442:
		d.proto = "STUN"
		d.push("stun")
		d.info = fmt.Sprintf("STUN msg=0x%04x Len=%d", be16(payload[0:2]), be16(payload[2:4]))
		d.add("Session Traversal Utilities for NAT (STUN)",
			fmt.Sprintf("Tipo: 0x%04x", be16(payload[0:2])),
			fmt.Sprintf("Tamanho: %d bytes", be16(payload[2:4])))
	case (has(443) || has(8443)) && len(payload) > 0:
		d.proto = "QUIC"
		d.push("quic")
		hdrType := "Short Header (1-RTT)"
		if payload[0]&0x80 != 0 {
			hdrType = "Long Header"
		}
		d.info = fmt.Sprintf("QUIC %s (%d bytes)", hdrType, len(payload))
		d.add("QUIC", "Cabeçalho: "+hdrType, fmt.Sprintf("Dados: %d bytes", len(payload)))
	}
	d.addPayloadLayer(payload)
}

func (d *dissected) dhcp(p []byte) {
	if len(p) < 240 {
		return
	}
	d.proto = "DHCP"
	d.push("dhcp")
	d.hasApp = true
	xid := be32(p[4:8])
	msg := byte(0)
	host := ""
	for i := 240; i+1 < len(p); {
		code := p[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		l := int(p[i+1])
		if i+2+l > len(p) {
			break
		}
		if code == 53 && l >= 1 {
			msg = p[i+2]
		}
		if code == 12 {
			host = printable(string(p[i+2 : i+2+l]))
		}
		i += 2 + l
	}
	names := map[byte]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
	d.info = fmt.Sprintf("DHCP %s - Transaction ID 0x%08x", names[msg], xid)
	lines := []string{
		"Mensagem: " + names[msg],
		fmt.Sprintf("Transaction ID: 0x%08x", xid),
		"IP do cliente: " + net.IP(p[12:16]).String(),
		"IP oferecido: " + net.IP(p[16:20]).String(),
		"MAC do cliente: " + macStr(p[28:34]),
	}
	if host != "" {
		lines = append(lines, "Hostname: "+host)
	}
	d.add("Dynamic Host Configuration Protocol", lines...)
}

var dnsTypes = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}

var dnsRcodes = map[uint16]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}

func dnsTypeName(t uint16) string {
	if n, ok := dnsTypes[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

func dnsRcodeName(r uint16) string {
	if n, ok := dnsRcodes[r]; ok {
		return n
	}
	return fmt.Sprintf("RCODE%d", r)
}

func dnsName(p []byte, off int) (string, int) {
	var labels []string
	ret := len(p)
	jumped := false
	join := func() string {
		if len(labels) == 0 {
			return "<root>"
		}
		return printable(strings.Join(labels, "."))
	}
	for steps := 0; steps < 64; steps++ {
		if off >= len(p) {
			return join(), len(p)
		}
		l := int(p[off])
		switch {
		case l == 0:
			if !jumped {
				ret = off + 1
			}
			return join(), ret
		case l&0xC0 == 0xC0:
			if off+1 >= len(p) {
				return join(), len(p)
			}
			ptr := (l&0x3f)<<8 | int(p[off+1])
			if !jumped {
				ret = off + 2
				jumped = true
			}
			off = ptr
		default:
			if off+1+l > len(p) {
				return join(), len(p)
			}
			labels = append(labels, string(p[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return join(), ret
}

func (d *dissected) dns(p []byte, name string) {
	if len(p) < 12 {
		return
	}
	id, fl := be16(p[0:2]), be16(p[2:4])
	qd := int(be16(p[4:6]))
	an := int(be16(p[6:8]))
	ns := int(be16(p[8:10]))
	ar := int(be16(p[10:12]))

	qr := fl&0x8000 != 0
	opcode := (fl >> 11) & 0x0f
	aa := fl&0x0400 != 0
	tc := fl&0x0200 != 0
	rd := fl&0x0100 != 0
	ra := fl&0x0080 != 0
	rcode := fl & 0xf

	d.proto = name
	d.push(strings.ToLower(name))

	off := 12
	qname, qtype := "", uint16(0)
	for i := 0; i < qd && off < len(p); i++ {
		n, o2 := dnsName(p, off)
		if o2+4 > len(p) {
			break
		}
		if i == 0 {
			qname, qtype = n, be16(p[o2:])
		}
		off = o2 + 4
	}
	var answers []string
	for i := 0; i < an && i < 16 && off < len(p); i++ {
		_, o2 := dnsName(p, off)
		if o2+10 > len(p) {
			break
		}
		t, rdl := be16(p[o2:]), int(be16(p[o2+8:]))
		rs := o2 + 10
		if rs+rdl > len(p) {
			break
		}
		switch t {
		case 1: // A
			if rdl == 4 {
				ipStr := net.IP(p[rs : rs+4]).String()
				answers = append(answers, ipStr)
				if qr {
					d.dnsV4 = append(d.dnsV4, ipStr)
				}
			}
		case 28: // AAAA
			if rdl == 16 {
				ipStr := net.IP(p[rs : rs+16]).String()
				answers = append(answers, ipStr)
				if qr {
					d.dnsV6 = append(d.dnsV6, ipStr)
				}
			}
		case 2, 5, 12: // NS, CNAME, PTR
			n, _ := dnsName(p, rs)
			answers = append(answers, dnsTypeName(t)+" "+n)
		case 15: // MX
			if rdl >= 3 {
				pref := be16(p[rs : rs+2])
				exch, _ := dnsName(p, rs+2)
				answers = append(answers, fmt.Sprintf("MX %d %s", pref, exch))
			}
		case 16: // TXT
			if rdl >= 1 {
				tl := int(p[rs])
				if 1+tl <= rdl {
					answers = append(answers, fmt.Sprintf("TXT %q", printable(string(p[rs+1:rs+1+tl]))))
				}
			}
		case 33: // SRV
			if rdl >= 7 {
				prio, weight, port := be16(p[rs:rs+2]), be16(p[rs+2:rs+4]), be16(p[rs+4:rs+6])
				target, _ := dnsName(p, rs+6)
				answers = append(answers, fmt.Sprintf("SRV %d %d %d %s", prio, weight, port, target))
			}
		case 6: // SOA
			mname, _ := dnsName(p, rs)
			answers = append(answers, "SOA "+mname)
		}
		off = rs + rdl
	}
	if !qr && qname != "" && qname != "<root>" {
		d.dnsQ = qname
	}
	if qr && qname != "" && qname != "<root>" && (len(d.dnsV4) > 0 || len(d.dnsV6) > 0) {
		d.dnsDomain = strings.ToLower(strings.TrimSuffix(qname, "."))
	}
	kind := "Consulta"
	if qr {
		kind = "Resposta"
	}
	d.info = fmt.Sprintf("%s 0x%04x %s %s", kind, id, dnsTypeName(qtype), qname)
	if qr {
		if rcode != 0 {
			d.info += " — " + dnsRcodeName(rcode)
		}
		if len(answers) > 0 {
			d.info += " → " + strings.Join(answers, ", ")
		}
	}
	var flagList []string
	if qr {
		flagList = append(flagList, "QR")
	}
	if aa {
		flagList = append(flagList, "AA")
	}
	if tc {
		flagList = append(flagList, "TC")
	}
	if rd {
		flagList = append(flagList, "RD")
	}
	if ra {
		flagList = append(flagList, "RA")
	}
	lines := []string{
		fmt.Sprintf("ID: 0x%04x", id),
		fmt.Sprintf("Tipo: %s (Opcode=%d)", kind, opcode),
		fmt.Sprintf("Flags: 0x%04x (%s)  RCODE: %s", fl, strings.Join(flagList, ", "), dnsRcodeName(rcode)),
		"Nome: " + qname,
		"Tipo de registo: " + dnsTypeName(qtype),
		fmt.Sprintf("Perguntas: %d  Respostas: %d  Autoridade: %d  Adicional: %d", qd, an, ns, ar),
	}
	for _, a := range answers {
		lines = append(lines, "Resposta: "+a)
	}
	d.add("Domain Name System", lines...)
}

func (d *dissected) icmp(b []byte) {
	d.proto = "ICMP"
	d.push("icmp")
	if len(b) < 4 {
		d.info = "ICMP truncado"
		return
	}
	t, c := b[0], b[1]
	names := map[byte]string{
		0: "Echo reply", 3: "Destination unreachable", 4: "Source quench",
		5: "Redirect", 8: "Echo request", 11: "Time exceeded", 12: "Parameter problem",
	}
	n := names[t]
	if n == "" {
		n = fmt.Sprintf("Tipo %d", t)
	}
	d.info = fmt.Sprintf("%s (código %d)", n, c)
	lines := []string{fmt.Sprintf("Tipo: %d (%s)", t, n), fmt.Sprintf("Código: %d", c)}
	if (t == 0 || t == 8) && len(b) >= 8 {
		d.info += fmt.Sprintf(" id=0x%04x seq=%d", be16(b[4:6]), be16(b[6:8]))
		lines = append(lines, fmt.Sprintf("Identificador: 0x%04x", be16(b[4:6])), fmt.Sprintf("Sequência: %d", be16(b[6:8])))
	}
	d.add("Internet Control Message Protocol", lines...)
	if len(b) > 8 {
		d.addPayloadLayer(b[8:])
	}
}

func (d *dissected) icmp6(b []byte) {
	d.proto = "ICMPv6"
	d.push("icmpv6")
	if len(b) < 4 {
		d.info = "ICMPv6 truncado"
		return
	}
	names := map[byte]string{
		1: "Destination unreachable", 128: "Echo request", 129: "Echo reply",
		133: "Router solicitation", 134: "Router advertisement",
		135: "Neighbor solicitation", 136: "Neighbor advertisement",
	}
	n := names[b[0]]
	if n == "" {
		n = fmt.Sprintf("Tipo %d", b[0])
	}
	d.info = n
	d.add("ICMPv6", fmt.Sprintf("Tipo: %d (%s)", b[0], n), fmt.Sprintf("Código: %d", b[1]))
	if len(b) > 8 {
		d.addPayloadLayer(b[8:])
	}
}
