package main

import (
	"database/sql"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	maxDNSEntries     = 20000
	maxDNSProxyInMenu = 64
)

type SiteVisit struct {
	IP        string `json:"ip"`
	Domain    string `json:"domain"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Count     int    `json:"count"`
	pending   int    // delta ainda não persistido no SQLite
}

type SiteLogResponse struct {
	Sites      []SiteVisit `json:"sites"`
	Monitoring bool        `json:"monitoring"`
	Error      string      `json:"error,omitempty"`
}

var (
	dnsMu       sync.Mutex
	dnsMap      = map[string]map[string]*SiteVisit{} // ip -> domain -> visit
	dnsTotal    int
	dnsOn       bool
	dnsErrMsg   string
	dnsOnce     sync.Once
	dnsConn     *net.UDPConn
	dnsStopCh   = make(chan struct{})
	dnsStopOnce sync.Once
	dnsUpstream = "1.1.1.1:53"
	flushMu     sync.Mutex // serializa flush e limpeza para um apagar não ser "ressuscitado" pelo flush
)

func startDNSMonitor(a *App) {
	dnsOnce.Do(func() {
		// O flush periódico roda SEMPRE (mesmo se a porta 53/UDP falhar), pois a
		// captura de pacotes (Wireshark) também alimenta recordQuery().
		go flushDNSLoop(a)
		go runDNSProxy(a)
	})
}

func stopDNSMonitor() {
	dnsStopOnce.Do(func() {
		close(dnsStopCh)
		dnsMu.Lock()
		c := dnsConn
		dnsConn = nil
		dnsOn = false
		dnsMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	})
}

func setDNSStatus(on bool, errMsg string) {
	dnsMu.Lock()
	dnsOn, dnsErrMsg = on, errMsg
	dnsMu.Unlock()
}

func recordQuery(ip, domain string) {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	ip = strings.TrimSpace(ip)
	if domain == "" || ip == "" {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	dnsMu.Lock()
	defer dnsMu.Unlock()
	byDomain := dnsMap[ip]
	if byDomain == nil {
		if dnsTotal >= maxDNSEntries {
			evictFlushedDNSEntriesLocked()
			if dnsTotal >= maxDNSEntries {
				return
			}
		}
		byDomain = map[string]*SiteVisit{}
		dnsMap[ip] = byDomain
	}
	v := byDomain[domain]
	if v == nil {
		if dnsTotal >= maxDNSEntries {
			evictFlushedDNSEntriesLocked()
			if dnsTotal >= maxDNSEntries {
				return
			}
		}
		v = &SiteVisit{IP: ip, Domain: domain, FirstSeen: now}
		byDomain[domain] = v
		dnsTotal++
	}
	v.LastSeen = now
	v.Count++
	v.pending++
}

func evictFlushedDNSEntriesLocked() {
	removed := 0
	for ip, byDomain := range dnsMap {
		for dom, v := range byDomain {
			if v.pending == 0 {
				delete(byDomain, dom)
				dnsTotal--
				removed++
				if removed >= 2000 {
					if len(byDomain) == 0 {
						delete(dnsMap, ip)
					}
					return
				}
			}
		}
		if len(byDomain) == 0 {
			delete(dnsMap, ip)
		}
	}
}

// Lê só o nome do domínio perguntado no cabeçalho DNS (não interpreta o resto do pacote).
func parseDNSQuestion(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	if qdcount == 0 {
		return "", false
	}
	i := 12
	var labels []string
	for i < len(msg) {
		if i >= len(msg) {
			return "", false
		}
		l := int(msg[i])
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 { // ponteiro de compressão não é esperado no nome da pergunta
			return "", false
		}
		i++
		if i+l > len(msg) {
			return "", false
		}
		labels = append(labels, string(msg[i:i+l]))
		i += l
	}
	if len(labels) == 0 {
		return "", false
	}
	return strings.ToLower(strings.Join(labels, ".")), true
}

func runDNSProxy(a *App) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 53, IP: net.IPv4zero})
	if err != nil {
		setDNSStatus(false, "Não foi possível abrir a porta 53/UDP: "+err.Error()+
			". As consultas DNS capturadas pela aba Wireshark continuam sendo registadas automaticamente. "+
			"Para usar este PC como servidor DNS, libere a porta 53 e execute como Administrador/root.")
		return
	}
	dnsMu.Lock()
	dnsConn = conn
	dnsMu.Unlock()
	setDNSStatus(true, "")

	up, err := net.ResolveUDPAddr("udp", dnsUpstream)
	if err != nil {
		setDNSStatus(false, "Endereço DNS upstream inválido.")
		return
	}

	sem := make(chan struct{}, maxDNSProxyInMenu)
	buf := make([]byte, 1500)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-dnsStopCh:
				return
			default:
				continue
			}
		}
		msg := make([]byte, n)
		copy(msg, buf[:n])

		if domain, ok := parseDNSQuestion(msg); ok {
			recordQuery(src.IP.String(), domain)
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				proxyToUpstream(conn, src, up, msg)
			}()
		default:
			// Descarta excesso sob flood sem explodir goroutines.
		}
	}
}

func proxyToUpstream(clientConn *net.UDPConn, client *net.UDPAddr, upstream *net.UDPAddr, query []byte) {
	uc, err := net.DialUDP("udp", nil, upstream)
	if err != nil {
		return
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uc.Write(query); err != nil {
		return
	}
	resp := make([]byte, 1500)
	n, err := uc.Read(resp)
	if err != nil {
		return
	}
	_, _ = clientConn.WriteToUDP(resp[:n], client)
}

const siteVisitsSchema = `
CREATE TABLE IF NOT EXISTS site_visits (
	ip TEXT NOT NULL,
	domain TEXT NOT NULL,
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	count INTEGER NOT NULL,
	PRIMARY KEY (ip, domain)
);`

func flushDNSLoop(a *App) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-dnsStopCh:
			return
		case <-t.C:
			flushDNS(a)
		}
	}
}

type dnsRow struct {
	ip, domain, first, last string
	delta                   int
}

func flushDNS(a *App) {
	flushMu.Lock()
	defer flushMu.Unlock()
	dnsMu.Lock()
	var rows []dnsRow
	for ip, byDomain := range dnsMap {
		for domain, v := range byDomain {
			if v.pending > 0 {
				rows = append(rows, dnsRow{ip, domain, v.FirstSeen, v.LastSeen, v.pending})
			}
		}
	}
	dnsMu.Unlock()
	if len(rows) == 0 {
		return
	}

	db, err := a.openDB()
	if err != nil {
		return
	}
	defer db.Close()
	if _, err := db.Exec(siteVisitsSchema); err != nil {
		return
	}
	tx, err := db.Begin()
	if err != nil {
		return
	}
	for _, r := range rows {
		// Soma o delta ao count existente no SQLite (não perde histórico ao reiniciar!).
		_, _ = tx.Exec(`INSERT INTO site_visits (ip, domain, first_seen, last_seen, count) VALUES (?,?,?,?,?)
			ON CONFLICT(ip, domain) DO UPDATE SET last_seen=excluded.last_seen, count = site_visits.count + excluded.count`,
			r.ip, r.domain, r.first, r.last, r.delta)
	}
	if err := tx.Commit(); err != nil {
		return
	}

	dnsMu.Lock()
	for _, r := range rows {
		if byDomain := dnsMap[r.ip]; byDomain != nil {
			if v := byDomain[r.domain]; v != nil {
				v.pending -= r.delta
				if v.pending < 0 {
					v.pending = 0
				}
			}
		}
	}
	dnsMu.Unlock()
}

func (a *App) siteLog(ip, room string) SiteLogResponse {
	flushDNS(a) // garante que o que está em memória também apareça

	db, err := a.openDB()
	if err != nil {
		return SiteLogResponse{Sites: []SiteVisit{}, Monitoring: false, Error: "Erro ao abrir base de dados."}
	}
	defer db.Close()
	_, _ = db.Exec(siteVisitsSchema)

	query := `SELECT ip, domain, first_seen, last_seen, count FROM site_visits`
	where := []string{}
	args := []any{}
	if ip != "" {
		where = append(where, `ip = ?`)
		args = append(args, ip)
	}
	if room != "" {
		// Sites da sala = consultas feitas pelos IPs que já apareceram nos registos dessa sala.
		ips, err := a.roomIPs(room)
		if err != nil || len(ips) == 0 {
			dnsMu.Lock()
			on, em := dnsOn, dnsErrMsg
			dnsMu.Unlock()
			return SiteLogResponse{Sites: []SiteVisit{}, Monitoring: on, Error: em}
		}
		ph := make([]string, len(ips))
		for i, v := range ips {
			ph[i] = "?"
			args = append(args, v)
		}
		where = append(where, `ip IN (`+strings.Join(ph, ",")+`)`)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `)
	}
	query += ` ORDER BY last_seen DESC LIMIT 1000`

	rows, err := db.Query(query, args...)
	out := []SiteVisit{}
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var v SiteVisit
			if rows.Scan(&v.IP, &v.Domain, &v.FirstSeen, &v.LastSeen, &v.Count) == nil {
				out = append(out, v)
			}
		}
	}

	dnsMu.Lock()
	on, em := dnsOn, dnsErrMsg
	dnsMu.Unlock()
	return SiteLogResponse{Sites: out, Monitoring: on || cm.IsRunning(), Error: em}
}

var _ = sql.ErrNoRows
