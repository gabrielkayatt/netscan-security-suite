package main

// Resolução automática e segura de endereços IPv6 e MACs da LAN para IPv4
// na exibição da lista de pacotes e contagem de tráfego.
// IMPORTANTE: os bytes originais do pacote (.pcap) e a árvore de camadas (Detail)
// permanecem 100% intactos e fiéis ao tráfego real capturado.

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type ip4Job struct {
	v6   string
	host string // opcional (HTTP Host / TLS SNI)
}

type ip4Mapper struct {
	mu        sync.RWMutex
	v6ToV4    map[string]string   // IPv6 normalizado -> IPv4 ("" = falha em cache)
	macToV4   map[string]string   // MAC minúsculo -> IPv4 da LAN
	domV4     map[string]string   // domínio -> primeiro IPv4 (registro A)
	domV6     map[string][]string // domínio -> IPv6s (registros AAAA)
	pending   map[string]bool
	queue     chan ip4Job
	startOnce sync.Once
	resolver  *net.Resolver
}

var ip4m = newIP4Mapper()

func newIP4Mapper() *ip4Mapper {
	return &ip4Mapper{
		v6ToV4:   map[string]string{},
		macToV4:  map[string]string{},
		domV4:    map[string]string{},
		domV6:    map[string][]string{},
		pending:  map[string]bool{},
		queue:    make(chan ip4Job, 256),
		resolver: net.DefaultResolver,
	}
}

func (m *ip4Mapper) startWorkers() {
	m.startOnce.Do(func() {
		for i := 0; i < 8; i++ {
			go m.worker()
		}
	})
}

func (m *ip4Mapper) worker() {
	for job := range m.queue {
		v4 := m.lookupExternalV4(job.v6, job.host)
		m.mu.Lock()
		delete(m.pending, job.v6)
		// Não sobrescreve acerto anterior com vazio.
		if prev, ok := m.v6ToV4[job.v6]; !ok || (prev == "" && v4 != "") {
			m.v6ToV4[job.v6] = v4
		}
		m.mu.Unlock()
	}
}

func (m *ip4Mapper) lookupExternalV4(v6, host string) string {
	// 1) Se temos HTTP Host ou TLS SNI confiável, resolve diretamente o IPv4 do host.
	if host != "" {
		if ip := m.resolveHostV4(host); ip != "" {
			return ip
		}
	}
	// 2) Fallback: PTR reverso do IPv6 -> consulta A (IPv4) do nome retornado.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	names, err := m.resolver.LookupAddr(ctx, v6)
	if err != nil {
		return ""
	}
	for _, n := range names {
		if ip := m.resolveHostV4(strings.TrimSuffix(n, ".")); ip != "" {
			return ip
		}
	}
	return ""
}

func (m *ip4Mapper) resolveHostV4(host string) string {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	ips, err := m.resolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

func isUnicastMAC(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
		return false
	}
	if strings.HasPrefix(mac, "01:00:5e:") || strings.HasPrefix(mac, "33:33:") {
		return false
	}
	// Bit multicast (LSB do primeiro octeto)
	var hi byte
	c := mac[1]
	switch {
	case c >= '0' && c <= '9':
		hi = c - '0'
	case c >= 'a' && c <= 'f':
		hi = c - 'a' + 10
	case c >= 'A' && c <= 'F':
		hi = c - 'A' + 10
	default:
		return false
	}
	return hi&1 == 0
}

func isLANIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsLoopback()
}

// SeedLocal carrega os mapeamentos confiáveis locais (interfaces do PC e tabela ARP).
func (m *ip4Mapper) SeedLocal() {
	m.startWorkers()
	ifs, _ := net.Interfaces()
	arp := readARP()

	m.mu.Lock()
	defer m.mu.Unlock()

	m.v6ToV4["::1"] = "127.0.0.1"

	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var v4Str string
		var v6List []string
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				if v4Str == "" || (!strings.HasPrefix(v4.String(), "169.254.") && strings.HasPrefix(v4Str, "169.254.")) {
					v4Str = v4.String()
				}
			} else if ipn.IP.To16() != nil {
				v6List = append(v6List, ipn.IP.String())
			}
		}
		if v4Str != "" {
			for _, v6 := range v6List {
				m.v6ToV4[v6] = v4Str
			}
			if mac := strings.ToLower(ifc.HardwareAddr.String()); isUnicastMAC(mac) {
				m.macToV4[mac] = v4Str
			}
		}
	}

	for ipStr, mac := range arp {
		lmac := strings.ToLower(mac)
		if ip := net.ParseIP(ipStr); isLANIPv4(ip) && isUnicastMAC(lmac) {
			m.macToV4[lmac] = ip.To4().String()
		}
	}
}

func (m *ip4Mapper) enqueue(v6, host string) {
	m.startWorkers()
	m.mu.Lock()
	if len(m.v6ToV4) > 20000 {
		m.mu.Unlock()
		return
	}
	if existing, ok := m.v6ToV4[v6]; ok && (existing != "" || host == "") {
		m.mu.Unlock()
		return
	}
	if m.pending[v6] {
		m.mu.Unlock()
		return
	}
	m.pending[v6] = true
	m.mu.Unlock()

	select {
	case m.queue <- ip4Job{v6: v6, host: host}:
	default:
		m.mu.Lock()
		delete(m.pending, v6)
		m.mu.Unlock()
	}
}

// Observe aprende mapeamentos MAC->IPv4 (apenas LAN!), correlações DNS A<->AAAA
// e dispara lookups assíncronos quando vê HTTP Host / TLS SNI sobre IPv6.
func (m *ip4Mapper) Observe(d *dissected) {
	if d == nil {
		return
	}
	srcIP := net.ParseIP(d.src)
	dstIP := net.ParseIP(d.dst)

	var v6ForHost string
	needLock := (d.ethSrc != "" && isLANIPv4(srcIP) && isUnicastMAC(d.ethSrc)) ||
		(d.ethDst != "" && isLANIPv4(dstIP) && isUnicastMAC(d.ethDst)) ||
		d.dnsDomain != ""

	if needLock {
		m.mu.Lock()
		// Regra crítica: só associa MAC -> IPv4 quando o IP é privado/link-local/loopback,
		// nunca gravando um IP público da internet sob o MAC do roteador.
		if d.ethSrc != "" && isLANIPv4(srcIP) && isUnicastMAC(d.ethSrc) {
			m.macToV4[d.ethSrc] = srcIP.To4().String()
		}
		if d.ethDst != "" && isLANIPv4(dstIP) && isUnicastMAC(d.ethDst) {
			m.macToV4[d.ethDst] = dstIP.To4().String()
		}
		if d.dnsDomain != "" {
			if len(d.dnsV4) > 0 {
				if v4 := net.ParseIP(d.dnsV4[0]); v4 != nil && v4.To4() != nil {
					m.domV4[d.dnsDomain] = v4.To4().String()
				}
			}
			for _, raw6 := range d.dnsV6 {
				if ip6 := net.ParseIP(raw6); ip6 != nil && ip6.To4() == nil {
					s6 := ip6.String()
					m.domV6[d.dnsDomain] = appendUnique(m.domV6[d.dnsDomain], s6)
				}
			}
			if v4 := m.domV4[d.dnsDomain]; v4 != "" {
				for _, s6 := range m.domV6[d.dnsDomain] {
					m.v6ToV4[s6] = v4
				}
			}
		}
		m.mu.Unlock()
	}

	if d.host != "" {
		if srcIP != nil && srcIP.To4() == nil && srcIP.IsGlobalUnicast() {
			v6ForHost = srcIP.String()
		} else if dstIP != nil && dstIP.To4() == nil && dstIP.IsGlobalUnicast() {
			v6ForHost = dstIP.String()
		}
		if v6ForHost != "" {
			m.enqueue(v6ForHost, d.host)
		}
	}
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	if len(list) >= 32 {
		return list
	}
	return append(list, s)
}

// Resolve devolve o endereço IPv4 correspondente para exibição quando houver
// mapeamento confiável; caso contrário devolve addr original sem alterações.
func (m *ip4Mapper) Resolve(addr, ethMAC string) string {
	if addr == "" {
		return addr
	}
	// Já é IPv4?
	if ip := net.ParseIP(addr); ip != nil {
		if ip.To4() != nil {
			return addr
		}
		key := ip.String()
		m.mu.RLock()
		mapped, ok := m.v6ToV4[key]
		var lanV4 string
		if (!ok || mapped == "") && ip.IsLinkLocalUnicast() && ethMAC != "" {
			if isUnicastMAC(ethMAC) {
				lanV4 = m.macToV4[ethMAC]
			}
		}
		m.mu.RUnlock()

		if mapped != "" {
			return mapped
		}
		if lanV4 != "" {
			return lanV4
		}
		if !ok && ip.IsGlobalUnicast() {
			m.enqueue(key, "")
		}
		return addr
	}

	// Frame só de MAC (ex.: L2 discovery / broadcast)
	low := strings.ToLower(addr)
	if isUnicastMAC(low) {
		m.mu.RLock()
		v4 := m.macToV4[low]
		m.mu.RUnlock()
		if v4 != "" {
			return v4
		}
	}
	return addr
}

// SnapshotResolved devolve uma cópia leve dos mapeamentos IPv6 -> IPv4 confirmados
// para atualização retroativa das linhas já exibidas na interface.
func (m *ip4Mapper) SnapshotResolved() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.v6ToV4) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, v := range m.v6ToV4 {
		if v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
