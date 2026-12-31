package main

// Filtro de captura nativo em Go puro (sem libpcap/Npcap/Wireshark).
// Aceita sintaxe clássica BPF (tcp port 443, host 192.168.15.1, net 192.168.15.0/24,
// not port 22, portrange 80-443) e operadores/expressões no estilo Wireshark
// (&&, ||, !, tcp.port == 443, ip.addr == 192.168.15.0/24, len > 100).

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type cfTokKind int

const (
	cfEOF cfTokKind = iota
	cfLParen
	cfRParen
	cfAnd
	cfOr
	cfNot
	cfOp
	cfWord
)

type cfTok struct {
	k cfTokKind
	v string
}

var cfProtos = map[string]string{
	"eth": "eth", "vlan": "vlan", "arp": "arp",
	"ip": "ip", "ipv4": "ip", "ip6": "ipv6", "ipv6": "ipv6",
	"tcp": "tcp", "udp": "udp",
	"icmp": "icmp", "icmp6": "icmpv6", "icmpv6": "icmpv6", "igmp": "igmp",
	"dns": "dns", "mdns": "mdns", "llmnr": "llmnr", "dhcp": "dhcp",
	"http": "http", "tls": "tls", "ssh": "ssh", "quic": "quic",
	"ntp": "ntp", "ssdp": "ssdp", "smb": "smb", "ftp": "ftp",
	"smtp": "smtp", "pop3": "pop3", "imap": "imap", "telnet": "telnet", "stun": "stun",
}

func cfTokenize(expr string) ([]cfTok, error) {
	var out []cfTok
	for i := 0; i < len(expr); {
		c := expr[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '(' {
			out = append(out, cfTok{cfLParen, "("})
			i++
			continue
		}
		if c == ')' {
			out = append(out, cfTok{cfRParen, ")"})
			i++
			continue
		}
		if c == '&' && i+1 < len(expr) && expr[i+1] == '&' {
			out = append(out, cfTok{cfAnd, "&&"})
			i += 2
			continue
		}
		if c == '|' && i+1 < len(expr) && expr[i+1] == '|' {
			out = append(out, cfTok{cfOr, "||"})
			i += 2
			continue
		}
		if c == '!' && !(i+1 < len(expr) && expr[i+1] == '=') {
			out = append(out, cfTok{cfNot, "!"})
			i++
			continue
		}
		if i+1 < len(expr) {
			two := expr[i : i+2]
			if two == "==" || two == "!=" || two == ">=" || two == "<=" {
				out = append(out, cfTok{cfOp, two})
				i += 2
				continue
			}
		}
		if c == '>' || c == '<' || c == '=' {
			if c == '=' {
				out = append(out, cfTok{cfOp, "=="})
			} else {
				out = append(out, cfTok{cfOp, string(c)})
			}
			i++
			continue
		}
		if c == '"' || c == '\'' {
			q := c
			i++
			var sb strings.Builder
			closed := false
			for i < len(expr) {
				if expr[i] == q {
					i++
					closed = true
					break
				}
				sb.WriteByte(expr[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("aspas não fechadas")
			}
			out = append(out, cfTok{cfWord, sb.String()})
			continue
		}
		start := i
		for i < len(expr) && !strings.ContainsRune(" \t\r\n()&|!=<>", rune(expr[i])) {
			i++
		}
		if i == start {
			return nil, fmt.Errorf("caractere inesperado: %q", expr[i])
		}
		w := expr[start:i]
		switch strings.ToLower(w) {
		case "and":
			out = append(out, cfTok{cfAnd, w})
		case "or":
			out = append(out, cfTok{cfOr, w})
		case "not":
			out = append(out, cfTok{cfNot, w})
		default:
			out = append(out, cfTok{cfWord, w})
		}
	}
	return out, nil
}

type cfFunc func(d *dissected, origLen int) bool

func hasChain(d *dissected, tag string) bool {
	for _, c := range d.chain {
		if c == tag {
			return true
		}
	}
	return false
}

func cfNumCmp(a int, op string, b int) bool {
	switch op {
	case "==":
		return a == b
	case "!=":
		return a != b
	case ">=":
		return a >= b
	case "<=":
		return a <= b
	case ">":
		return a > b
	case "<":
		return a < b
	}
	return false
}

func cfIPMatcher(spec string) (func(string) bool, error) {
	if strings.Contains(spec, "/") {
		_, ipNet, err := net.ParseCIDR(spec)
		if err != nil {
			return nil, fmt.Errorf("CIDR inválido: %q", spec)
		}
		return func(s string) bool {
			ip := net.ParseIP(s)
			return ip != nil && ipNet.Contains(ip)
		}, nil
	}
	target := net.ParseIP(spec)
	if target == nil {
		return nil, fmt.Errorf("endereço IP inválido: %q", spec)
	}
	return func(s string) bool {
		ip := net.ParseIP(s)
		return ip != nil && ip.Equal(target)
	}, nil
}

func parsePortNum(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("porta inválida: %q", s)
	}
	return n, nil
}

func parsePortRange(s string) (int, int, error) {
	loS, hiS, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("intervalo de portas inválido (use ex. 80-443): %q", s)
	}
	lo, err := parsePortNum(loS)
	if err != nil {
		return 0, 0, err
	}
	hi, err := parsePortNum(hiS)
	if err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("intervalo de portas invertido: %q", s)
	}
	return lo, hi, nil
}

type cfParser struct {
	toks []cfTok
	pos  int
}

func (p *cfParser) peek() cfTok {
	if p.pos >= len(p.toks) {
		return cfTok{k: cfEOF}
	}
	return p.toks[p.pos]
}

func (p *cfParser) next() cfTok {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *cfParser) parseOr() (cfFunc, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().k == cfOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(d *dissected, n int) bool { return l(d, n) || r(d, n) }
	}
	return left, nil
}

func (p *cfParser) parseAnd() (cfFunc, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek().k == cfAnd {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(d *dissected, n int) bool { return l(d, n) && r(d, n) }
	}
	return left, nil
}

func (p *cfParser) parseNot() (cfFunc, error) {
	if p.peek().k == cfNot {
		p.next()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return func(d *dissected, n int) bool { return !inner(d, n) }, nil
	}
	return p.parsePrimary()
}

func (p *cfParser) parsePrimary() (cfFunc, error) {
	tok := p.peek()
	if tok.k == cfEOF {
		return nil, fmt.Errorf("expressão incompleta")
	}
	if tok.k == cfLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().k != cfRParen {
			return nil, fmt.Errorf("parêntese ')' esperado")
		}
		p.next()
		return inner, nil
	}
	if tok.k != cfWord {
		return nil, fmt.Errorf("token inesperado: %q", tok.v)
	}

	first := p.next().v
	low := strings.ToLower(first)

	// Forma estilo Wireshark: campo <op> valor
	if p.peek().k == cfOp {
		op := p.next().v
		vt := p.next()
		if vt.k != cfWord {
			return nil, fmt.Errorf("valor esperado após %q", op)
		}
		return cfCompileCmp(low, op, vt.v)
	}

	// Forma clássica BPF: [tcp|udp] [src|dst] (port|portrange|host|net) <val>
	var l4, dir string
	cur := low
	if cur == "tcp" || cur == "udp" {
		if p.peek().k == cfWord {
			nxt := strings.ToLower(p.peek().v)
			if nxt == "src" || nxt == "dst" || nxt == "port" || nxt == "portrange" {
				l4 = cur
				cur = strings.ToLower(p.next().v)
			}
		}
	}
	if cur == "src" || cur == "dst" {
		if p.peek().k == cfWord {
			nxt := strings.ToLower(p.peek().v)
			if nxt == "host" || nxt == "net" || nxt == "port" || nxt == "portrange" {
				dir = cur
				cur = strings.ToLower(p.next().v)
			}
		}
	}

	switch cur {
	case "host", "net":
		if p.peek().k != cfWord {
			return nil, fmt.Errorf("endereço esperado após %q", cur)
		}
		val := p.next().v
		match, err := cfIPMatcher(val)
		if err != nil {
			return nil, err
		}
		return func(d *dissected, _ int) bool {
			hitSrc := match(d.src) || (d.rawSrc != "" && match(d.rawSrc))
			hitDst := match(d.dst) || (d.rawDst != "" && match(d.rawDst))
			if dir == "src" {
				return hitSrc
			}
			if dir == "dst" {
				return hitDst
			}
			return hitSrc || hitDst
		}, nil

	case "port":
		if p.peek().k != cfWord {
			return nil, fmt.Errorf("número de porta esperado após \"port\"")
		}
		portNum, err := parsePortNum(p.next().v)
		if err != nil {
			return nil, err
		}
		return func(d *dissected, _ int) bool {
			if l4 != "" && !hasChain(d, l4) {
				return false
			}
			if dir == "src" {
				return d.sp == portNum
			}
			if dir == "dst" {
				return d.dp == portNum
			}
			return d.sp == portNum || d.dp == portNum
		}, nil

	case "portrange":
		if p.peek().k != cfWord {
			return nil, fmt.Errorf("intervalo esperado após \"portrange\"")
		}
		lo, hi, err := parsePortRange(p.next().v)
		if err != nil {
			return nil, err
		}
		return func(d *dissected, _ int) bool {
			if l4 != "" && !hasChain(d, l4) {
				return false
			}
			inSrc := d.sp >= lo && d.sp <= hi
			inDst := d.dp >= lo && d.dp <= hi
			if dir == "src" {
				return inSrc
			}
			if dir == "dst" {
				return inDst
			}
			return inSrc || inDst
		}, nil

	case "greater":
		if p.peek().k != cfWord {
			return nil, fmt.Errorf("tamanho esperado após \"greater\"")
		}
		n, err := strconv.Atoi(p.next().v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("tamanho inválido após \"greater\"")
		}
		return func(_ *dissected, origLen int) bool { return origLen > n }, nil

	case "less":
		if p.peek().k != cfWord {
			return nil, fmt.Errorf("tamanho esperado após \"less\"")
		}
		n, err := strconv.Atoi(p.next().v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("tamanho inválido após \"less\"")
		}
		return func(_ *dissected, origLen int) bool { return origLen < n }, nil
	}

	if tag, ok := cfProtos[cur]; ok {
		return func(d *dissected, _ int) bool { return hasChain(d, tag) }, nil
	}

	return nil, fmt.Errorf("filtro de captura desconhecido: %q (ex.: tcp port 443, host 192.168.15.1, net 192.168.15.0/24, arp || dns)", first)
}

func cfCompileCmp(field, op, val string) (cfFunc, error) {
	switch field {
	case "ip.addr", "ip.host", "ip.src", "ip.dst", "ipv6.addr", "ipv6.src", "ipv6.dst":
		if op != "==" && op != "!=" {
			return nil, fmt.Errorf("use == ou != com %s", field)
		}
		match, err := cfIPMatcher(val)
		if err != nil {
			return nil, err
		}
		eq := op == "=="
		return func(d *dissected, _ int) bool {
			hitSrc := match(d.src) || (d.rawSrc != "" && match(d.rawSrc))
			hitDst := match(d.dst) || (d.rawDst != "" && match(d.rawDst))
			var hit bool
			switch {
			case strings.HasSuffix(field, ".src"):
				hit = hitSrc
			case strings.HasSuffix(field, ".dst"):
				hit = hitDst
			default:
				hit = hitSrc || hitDst
			}
			return hit == eq
		}, nil

	case "port", "srcport", "dstport", "tcp.port", "tcp.srcport", "tcp.dstport", "udp.port", "udp.srcport", "udp.dstport":
		portNum, err := parsePortNum(val)
		if err != nil {
			return nil, err
		}
		l4 := ""
		if strings.HasPrefix(field, "tcp.") {
			l4 = "tcp"
		} else if strings.HasPrefix(field, "udp.") {
			l4 = "udp"
		}
		isSrc := strings.HasSuffix(field, "srcport")
		isDst := strings.HasSuffix(field, "dstport")
		return func(d *dissected, _ int) bool {
			if l4 != "" && !hasChain(d, l4) {
				return false
			}
			var hit bool
			if isSrc {
				hit = d.sp == portNum
			} else if isDst {
				hit = d.dp == portNum
			} else {
				hit = d.sp == portNum || d.dp == portNum
			}
			if op == "!=" {
				return !hit
			}
			if op == "==" {
				return hit
			}
			if isSrc {
				return d.sp > 0 && cfNumCmp(d.sp, op, portNum)
			}
			if isDst {
				return d.dp > 0 && cfNumCmp(d.dp, op, portNum)
			}
			return (d.sp > 0 && cfNumCmp(d.sp, op, portNum)) || (d.dp > 0 && cfNumCmp(d.dp, op, portNum))
		}, nil

	case "len", "length", "frame.len", "frame.length":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("tamanho inválido: %q", val)
		}
		return func(_ *dissected, origLen int) bool { return cfNumCmp(origLen, op, n) }, nil
	}
	return nil, fmt.Errorf("campo de filtro desconhecido: %q", field)
}

func compileCapFilter(expr string) (func(*dissected, int) bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	toks, err := cfTokenize(expr)
	if err != nil {
		return nil, fmt.Errorf("Filtro de captura inválido: %w", err)
	}
	p := &cfParser{toks: toks}
	fn, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("Filtro de captura inválido: %w", err)
	}
	if p.peek().k != cfEOF {
		return nil, fmt.Errorf("Filtro de captura inválido: token inesperado %q", p.peek().v)
	}
	return fn, nil
}
