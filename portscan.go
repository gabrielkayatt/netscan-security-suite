package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func jsonDecode(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

var extraServices = map[int]string{
	20: "FTP-Data", 67: "DHCP", 69: "TFTP", 88: "Kerberos", 111: "RPCbind", 123: "NTP", 143: "IMAP",
	161: "SNMP", 389: "LDAP", 465: "SMTPS", 514: "Syslog", 587: "Submission", 631: "IPP", 636: "LDAPS",
	873: "rsync", 993: "IMAPS", 995: "POP3S", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2375: "Docker",
	3000: "HTTP-Dev", 5000: "UPnP/Flask", 5353: "mDNS", 5357: "WSDAPI", 5555: "ADB", 5985: "WinRM",
	5986: "WinRM-S", 7547: "TR-069", 8000: "HTTP-Alt", 8081: "HTTP-Alt", 8888: "HTTP-Alt", 9000: "HTTP-Alt",
	9100: "JetDirect", 9200: "Elasticsearch", 11211: "Memcached",
}

func portName(p int) string {
	for _, t := range targetPorts {
		if t.Port == p {
			return t.Name
		}
	}
	if n, ok := extraServices[p]; ok {
		return n
	}
	return "Desconhecido"
}

// Aceita: "common" (20 portas), "all" (1-65535), "1-1024", "22,80,8000-8100".
func parsePorts(spec string) ([]portInfo, error) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	switch spec {
	case "", "common", "comuns":
		return targetPorts, nil
	case "all", "todas", "full":
		spec = "1-65535"
	}
	seen := map[int]bool{}
	var out []portInfo
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := 0, 0
		if i := strings.Index(part, "-"); i >= 0 {
			a, e1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			b, e2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if e1 != nil || e2 != nil {
				return nil, fmt.Errorf("Intervalo de portas inválido: %q", part)
			}
			lo, hi = a, b
		} else {
			n, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("Porta inválida: %q", part)
			}
			lo, hi = n, n
		}
		if lo < 1 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("Portas devem estar entre 1 e 65535: %q", part)
		}
		for p := lo; p <= hi; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, portInfo{p, portName(p)})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Nenhuma porta informada.")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

type scanOpts struct {
	Ctx     context.Context
	Workers int
	Timeout time.Duration
	Done    *atomic.Int64                 // portas já testadas (progresso)
	Stop    *atomic.Bool                  // cancelamento
	OnOpen  func(ip string, d PortDetail) // chamado a cada porta aberta
}

// Varredura de portas: pool de goroutines; conexão + banner em paralelo.
func scanPorts(ips []string, ports []portInfo) map[string][]PortDetail {
	o := scanOpts{Workers: 400, Timeout: 700 * time.Millisecond}
	if len(ports) > 1000 { // varredura grande: mais workers, timeout menor
		o.Workers, o.Timeout = 500, 500*time.Millisecond
	}
	return scanPortsEx(ips, ports, o)
}

func scanPortsEx(ips []string, ports []portInfo, o scanOpts) map[string][]PortDetail {
	type job struct {
		ip string
		p  portInfo
	}
	jobs := make(chan job, 1024)
	res := map[string][]PortDetail{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	baseCtx := o.Ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	var dialer net.Dialer

	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if (o.Stop != nil && o.Stop.Load()) || baseCtx.Err() != nil {
					continue
				}
				callCtx, cancel := context.WithTimeout(baseCtx, o.Timeout)
				c, err := dialer.DialContext(callCtx, "tcp", net.JoinHostPort(j.ip, strconv.Itoa(j.p.Port)))
				cancel()
				if o.Done != nil {
					o.Done.Add(1)
				}
				if err != nil {
					continue
				}
				_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
				buf := make([]byte, 128)
				n, _ := c.Read(buf)
				_ = c.Close()

				banner := strings.TrimSpace(strings.Map(func(r rune) rune {
					if r < 0x20 || r > 0x7e {
						return ' '
					}
					return r
				}, string(buf[:n])))
				if banner == "" {
					banner = j.p.Name + " Active Service"
				}
				d := PortDetail{j.p.Port, j.p.Name, banner}
				mu.Lock()
				res[j.ip] = append(res[j.ip], d)
				mu.Unlock()
				if o.OnOpen != nil {
					o.OnOpen(j.ip, d)
				}
			}
		}()
	}
feed:
	for _, ip := range ips {
		for _, p := range ports {
			if (o.Stop != nil && o.Stop.Load()) || baseCtx.Err() != nil {
				break feed
			}
			select {
			case jobs <- job{ip, p}:
			case <-baseCtx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()

	for ip := range res {
		l := res[ip]
		sort.Slice(l, func(a, b int) bool { return l[a].Porta < l[b].Porta })
	}
	return res
}

/* ---------- Job de scan de portas (um host, com progresso) ---------- */

type portScanJob struct {
	mu      sync.Mutex
	ip      string
	spec    string
	total   int64
	done    atomic.Int64
	stop    atomic.Bool
	cancel  context.CancelFunc
	running bool
	stopped bool
	started time.Time
	elapsed int64
	open    []PortDetail
}

var psJob = &portScanJob{}

func (j *portScanJob) Start(ip, spec string, timeoutMs int) error {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil || p.To4() == nil {
		return errors.New("Informe um IPv4 válido.")
	}
	v4 := p.To4()
	if !(v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast()) {
		return errors.New("Por segurança, o scan de portas só é permitido em endereços de rede local (privados).")
	}
	ports, err := parsePorts(spec)
	if err != nil {
		return err
	}
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	if timeoutMs > 5000 {
		timeoutMs = 5000
	}
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return errors.New("Já existe um scan de portas em andamento.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	j.running, j.stopped = true, false
	j.ip, j.spec, j.total = v4.String(), spec, int64(len(ports))
	j.done.Store(0)
	j.stop.Store(false)
	j.cancel = cancel
	j.open, j.started, j.elapsed = nil, time.Now(), 0
	target := j.ip
	j.mu.Unlock()

	go func() {
		defer cancel()
		scanPortsEx([]string{target}, ports, scanOpts{
			Ctx: ctx, Workers: 500, Timeout: time.Duration(timeoutMs) * time.Millisecond,
			Done: &j.done, Stop: &j.stop,
			OnOpen: func(_ string, d PortDetail) {
				j.mu.Lock()
				j.open = append(j.open, d)
				j.mu.Unlock()
			},
		})
		j.mu.Lock()
		j.running = false
		j.stopped = j.stop.Load()
		j.cancel = nil
		j.elapsed = time.Since(j.started).Milliseconds()
		j.mu.Unlock()
	}()
	return nil
}

func (j *portScanJob) Status() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	open := append([]PortDetail(nil), j.open...)
	sort.Slice(open, func(a, b int) bool { return open[a].Porta < open[b].Porta })
	el := j.elapsed
	if j.running {
		el = time.Since(j.started).Milliseconds()
	}
	return map[string]any{
		"running": j.running, "stopped": j.stopped, "ip": j.ip, "ports": j.spec,
		"total": j.total, "done": j.done.Load(), "elapsed_ms": el,
		"open": open, "vulnerabilities": mapVulns(open),
	}
}

func (a *App) handlePortScan(w http.ResponseWriter, r *http.Request, action string) {
	switch action {
	case "portscan_start":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		var in struct {
			IP        string `json:"ip"`
			Ports     string `json:"ports"`
			TimeoutMs int    `json:"timeout_ms"`
		}
		if err := jsonDecode(r, &in); err != nil {
			writeErr(w, "Dados inválidos.")
			return
		}
		if err := psJob.Start(in.IP, in.Ports, in.TimeoutMs); err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"success": true})
	case "portscan_stop":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		psJob.stop.Store(true)
		psJob.mu.Lock()
		if psJob.cancel != nil {
			psJob.cancel()
		}
		psJob.mu.Unlock()
		writeJSON(w, map[string]bool{"success": true})
	case "portscan_status":
		writeJSON(w, psJob.Status())
	}
}
