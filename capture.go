package main

// Analisador de pacotes ao estilo Wireshark — 100% independente de programas externos.
// Windows: Microsoft-Windows-NDIS-PacketCapture via ETW (L2 completo) com fallback SIO_RCVALL.
// Linux:   AF_PACKET nativo do kernel (L2 completo).
// Filtros: compilador/avaliador BPF-like em Go puro (capfilter.go).

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	linkNull      = 0   // DLT_NULL (BSD loopback)
	linkEthernet  = 1   // DLT_EN10MB
	linkRaw       = 101 // DLT_RAW (pacote começa no cabeçalho IP)
	linkLoop      = 108 // DLT_LOOP (OpenBSD loopback)
	linkLinuxSLL  = 113 // DLT_LINUX_SLL (Linux "any" v1)
	linkLinuxSLL2 = 276 // DLT_LINUX_SLL2 (Linux "any" v2)

	maxPackets      = 50000
	maxCaptureBytes = 64 << 20 // 64 MiB em RAM para os pacotes capturados
	snapLen         = 65535
)

type capStats struct {
	KernelRecv uint64
	KernelDrop uint64
}

// Fonte de pacotes (implementada de forma nativa em capture_*.go).
type capSource interface {
	// Read lê o próximo pacote. n==0 && err==nil significa timeout (tentar novamente).
	Read(buf []byte) (n int, origLen int, ts time.Time, err error)
	// Stats devolve contadores do driver/kernel, quando suportado.
	Stats() (capStats, bool)
	// Interrupt pede parada imediata (seguro chamar de outra goroutine).
	Interrupt()
	// Close liberta o handle/socket/sessão (chamado apenas pela goroutine de leitura).
	Close() error
}

type CapPacket struct {
	ID      int     `json:"id"`
	T       float64 `json:"t"`
	TimeStr string  `json:"ts,omitempty"`
	Len     int     `json:"len"`
	OrigLen int     `json:"orig_len,omitempty"`
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	RawSrc  string  `json:"raw_src,omitempty"`
	RawDst  string  `json:"raw_dst,omitempty"`
	SPort   int     `json:"sp"`
	DPort   int     `json:"dp"`
	Proto   string  `json:"proto"`
	Chain   string  `json:"chain"`
	Info    string  `json:"info"`
	ts      time.Time
	data    []byte
}

type capMgr struct {
	mu         sync.Mutex
	wg         sync.WaitGroup
	running    bool
	gen        uint64
	iface      string
	engine     string
	bpf        string
	promisc    bool
	link       int
	hasLink    bool
	start      time.Time
	nextID     int
	base       int // ID de pkts[0]
	pkts       []*CapPacket
	memBytes   int64
	dropped    int
	kernelDrop uint64
	total      int
	bytes      int64
	errMsg     string
	src        capSource
}

var cm = &capMgr{nextID: 1, base: 1}

func (m *capMgr) Gen() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen
}

func (m *capMgr) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *capMgr) Start(ifName string, promisc bool, bpf string) error {
	bpf = strings.TrimSpace(bpf)
	ifName = strings.TrimSpace(ifName)
	if ifName == "" {
		return errors.New("Escolha uma interface.")
	}

	// Valida e compila o filtro nativo antes de abrir a placa/sessão.
	filterFn, ferr := compileCapFilter(bpf)
	if ferr != nil {
		return ferr
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return errors.New("Já existe uma captura em andamento.")
	}
	m.mu.Unlock()

	var (
		src    capSource
		link   int
		engine string
		err    error
	)

	switch {
	case ifName == "etw:all":
		engine = "ndis_etw"
		src, link, err = openETW(0)

	case strings.HasPrefix(ifName, "etw:"):
		rawName := strings.TrimPrefix(ifName, "etw:")
		ifc, e := net.InterfaceByName(rawName)
		if e != nil {
			return errors.New("Interface não encontrada: " + rawName)
		}
		if etwAvailable() {
			engine = "ndis_etw"
			src, link, err = openETW(uint32(ifc.Index))
			if err != nil {
				// Se for falta de privilégio, retorna direto; senão tenta fallback nativo raw socket.
				msgLow := strings.ToLower(err.Error())
				if !strings.Contains(msgLow, "permissão") && !strings.Contains(msgLow, "administrador") {
					if rSrc, rLink, rErr := openCapture(ifc, promisc); rErr == nil {
						src, link, err = rSrc, rLink, nil
						engine = "raw_socket"
					}
				}
			}
		} else {
			engine = "raw_socket"
			src, link, err = openCapture(ifc, promisc)
		}

	default:
		rawName := strings.TrimPrefix(ifName, "raw:")
		if runtime.GOOS == "linux" {
			engine = "af_packet"
		} else if runtime.GOOS == "windows" {
			engine = "raw_socket"
		} else {
			engine = runtime.GOOS
		}
		ifc, e := net.InterfaceByName(rawName)
		if e != nil {
			return errors.New("Interface não encontrada: " + rawName)
		}
		src, link, err = openCapture(ifc, promisc)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		src.Interrupt()
		_ = src.Close()
		return errors.New("Já existe uma captura em andamento.")
	}
	m.running = true
	m.src = src
	m.link = link
	m.hasLink = true
	m.iface = ifName
	m.engine = engine
	m.bpf = bpf
	// O motor NDIS ETW não alterna a NIC para modo promíscuo via flag.
	m.promisc = promisc && engine != "ndis_etw"
	m.errMsg = ""
	m.start = time.Now()
	m.gen++
	m.nextID = 1
	m.base = 1
	m.pkts = nil
	m.memBytes = 0
	m.dropped = 0
	m.kernelDrop = 0
	m.total = 0
	m.bytes = 0
	m.wg.Add(1)
	m.mu.Unlock()

	ip4m.SeedLocal()
	go m.loop(src, link, filterFn)
	return nil
}

func (m *capMgr) Stop() {
	m.mu.Lock()
	src := m.src
	m.running = false
	m.src = nil
	m.mu.Unlock()

	if src != nil {
		src.Interrupt()
	}
	m.wg.Wait()
}

func (m *capMgr) Clear() uint64 {
	resetTraffic()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pkts = nil
	m.memBytes = 0
	m.base = m.nextID
	m.dropped = 0
	m.kernelDrop = 0
	m.total = 0
	m.bytes = 0
	m.gen++
	return m.gen
}

func (m *capMgr) loop(src capSource, link int, filterFn func(*dissected, int) bool) {
	defer m.wg.Done()
	defer src.Close()

	buf := make([]byte, snapLen+64)
	local := localIPv4()
	var pktSinceStats int
	var firstTS time.Time

	for {
		m.mu.Lock()
		active := m.running && m.src == src
		m.mu.Unlock()
		if !active {
			return
		}

		n, origLen, ts, err := src.Read(buf)
		if err != nil {
			m.mu.Lock()
			if m.src == src && m.running {
				m.running = false
				m.src = nil
				m.errMsg = "Captura interrompida: " + err.Error()
			}
			if st, ok := src.Stats(); ok {
				m.kernelDrop = st.KernelDrop
			}
			m.mu.Unlock()
			return
		}
		if n == 0 {
			continue
		}

		if origLen < n {
			origLen = n
		}
		if ts.IsZero() {
			ts = time.Now()
		}

		data := make([]byte, n)
		copy(data, buf[:n])
		d := dissect(data, link)

		// Aprende mapeamentos IPv6/MAC -> IPv4 e resolve para exibição e contagem de tráfego.
		// Preserva rawSrc/rawDst para filtros e mantém bytes brutos intactos para Detail()/.pcap.
		d.rawSrc, d.rawDst = d.src, d.dst
		ip4m.Observe(d)
		dispSrc := ip4m.Resolve(d.src, d.ethSrc)
		dispDst := ip4m.Resolve(d.dst, d.ethDst)
		var rawSrcOut, rawDstOut string
		if dispSrc != d.src {
			rawSrcOut = d.src
			d.src = dispSrc
		}
		if dispDst != d.dst {
			rawDstOut = d.dst
			d.dst = dispDst
		}

		// Atualiza contadores reais de tráfego por IP (aba "Tráfego" e card do dispositivo).
		if dispSrc != "" || dispDst != "" {
			recordTraffic(dispSrc, dispDst, origLen)
		}

		// Consultas DNS vistas na rede alimentam a aba "Sites". Evita duplicar se o proxy DNS local já registou.
		if d.dnsQ != "" && net.ParseIP(d.src) != nil {
			_, toMe := local[d.dst]
			dnsMu.Lock()
			proxyOn := dnsOn
			dnsMu.Unlock()
			if !(toMe && proxyOn) {
				recordQuery(d.src, d.dnsQ)
			}
		}

		// Filtro de captura nativo em Go puro (descarta antes de entrar no buffer).
		if filterFn != nil && !filterFn(d, origLen) {
			continue
		}

		if firstTS.IsZero() {
			firstTS = ts
		}
		relT := ts.Sub(firstTS).Seconds()
		if relT < 0 {
			relT = 0
		}

		pktSinceStats++
		var kDrop uint64
		var hasStats bool
		if pktSinceStats >= 256 {
			pktSinceStats = 0
			if st, ok := src.Stats(); ok {
				kDrop = st.KernelDrop
				hasStats = true
			}
		}

		m.mu.Lock()
		if m.src != src {
			m.mu.Unlock()
			return
		}
		if hasStats {
			m.kernelDrop = kDrop
		}

		// Teto duplo: quantidade de pacotes e bytes em RAM.
		if len(m.pkts) >= maxPackets || m.memBytes+int64(n) > maxCaptureBytes {
			drop := min(5000, len(m.pkts))
			if drop == 0 && len(m.pkts) > 0 {
				drop = 1
			}
			for m.memBytes+int64(n) > maxCaptureBytes && drop < len(m.pkts) {
				drop = min(drop+1000, len(m.pkts))
			}
			var freed int64
			for i := 0; i < drop; i++ {
				freed += int64(len(m.pkts[i].data))
			}
			remaining := make([]*CapPacket, len(m.pkts)-drop)
			copy(remaining, m.pkts[drop:])
			m.pkts = remaining
			m.memBytes -= freed
			if m.memBytes < 0 {
				m.memBytes = 0
			}
			m.base += drop
			m.dropped += drop
		}

		p := &CapPacket{
			ID:      m.nextID,
			T:       relT,
			TimeStr: ts.Format("15:04:05.000000"),
			Len:     n,
			OrigLen: origLen,
			Src:     d.src,
			Dst:     d.dst,
			RawSrc:  rawSrcOut,
			RawDst:  rawDstOut,
			SPort:   d.sp,
			DPort:   d.dp,
			Proto:   d.proto,
			Chain:   strings.Join(d.chain, ":"),
			Info:    d.info,
			ts:      ts,
			data:    data,
		}
		m.nextID++
		m.total++
		m.bytes += int64(origLen)
		m.memBytes += int64(n)
		m.pkts = append(m.pkts, p)
		m.mu.Unlock()
	}
}

func (m *capMgr) Poll(since int) map[string]any {
	m.mu.Lock()
	src := m.src
	running := m.running
	m.mu.Unlock()

	if running && src != nil {
		if st, ok := src.Stats(); ok {
			m.mu.Lock()
			if m.src == src {
				m.kernelDrop = st.KernelDrop
			}
			m.mu.Unlock()
		}
	}

	resolved := ip4m.SnapshotResolved()

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(resolved) > 0 {
		for _, p := range m.pkts {
			if v4, ok := resolved[p.Src]; ok && v4 != "" {
				if p.RawSrc == "" {
					p.RawSrc = p.Src
				}
				p.Src = v4
			}
			if v4, ok := resolved[p.Dst]; ok && v4 != "" {
				if p.RawDst == "" {
					p.RawDst = p.Dst
				}
				p.Dst = v4
			}
		}
	}
	start := since + 1 - m.base
	if start < 0 {
		start = 0
	}
	out := []*CapPacket{}
	if start < len(m.pkts) {
		end := min(len(m.pkts), start+3000)
		out = append(out, m.pkts[start:end]...)
	}
	link := m.link
	if !m.hasLink {
		link = linkEthernet
	}
	res := map[string]any{
		"running":        m.running,
		"gen":            m.gen,
		"error":          m.errMsg,
		"iface":          m.iface,
		"engine":         m.engine,
		"bpf":            m.bpf,
		"promisc":        m.promisc,
		"total":          m.total,
		"bytes":          m.bytes,
		"dropped":        m.dropped,
		"kernel_dropped": m.kernelDrop,
		"link":           link,
		"packets":        out,
	}
	if len(resolved) > 0 {
		res["resolved"] = resolved
	}
	return res
}

func (m *capMgr) Detail(id int) (map[string]any, error) {
	m.mu.Lock()
	idx := id - m.base
	var p *CapPacket
	link, iface, engine := m.link, m.iface, m.engine
	if idx >= 0 && idx < len(m.pkts) {
		p = m.pkts[idx]
	}
	m.mu.Unlock()
	if p == nil {
		return nil, errors.New("Pacote não encontrado (pode ter sido descartado do buffer).")
	}
	d := dissect(p.data, link)
	origLen := p.OrigLen
	if origLen < len(p.data) {
		origLen = len(p.data)
	}
	sizeLine := fmt.Sprintf("Tamanho capturado: %d bytes", len(p.data))
	if origLen != len(p.data) {
		sizeLine = fmt.Sprintf("Tamanho: %d bytes no fio (%d bytes capturados)", origLen, len(p.data))
	}
	frame := []string{
		sizeLine,
		"Capturado em: " + p.ts.Format("2006-01-02 15:04:05.000000"),
		fmt.Sprintf("Tempo relativo: %.6f s", p.T),
		"Interface: " + iface + " (motor: " + engine + ")",
		fmt.Sprintf("Link-type (DLT): %d (%s)", link, dltName(link)),
		"Protocolos: " + strings.Join(d.chain, " › "),
	}
	if p.Src != d.src || p.Dst != d.dst {
		frame = append(frame, fmt.Sprintf("Endereços resolvidos (IPv4): %s → %s", p.Src, p.Dst))
	}
	layers := append([]Layer{{Title: fmt.Sprintf("Frame %d", p.ID), Lines: frame}}, d.layers...)
	return map[string]any{"packet": p, "layers": layers, "hex": hex.EncodeToString(p.data)}, nil
}

func (m *capMgr) WritePCAP(w http.ResponseWriter) {
	m.mu.Lock()
	pk := append([]*CapPacket(nil), m.pkts...)
	link := m.link
	hasLink := m.hasLink
	m.mu.Unlock()
	if !hasLink {
		link = linkEthernet
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="captura-`+time.Now().Format("20060102-150405")+`.pcap"`)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], snapLen)
	binary.LittleEndian.PutUint32(hdr[20:], uint32(link))
	_, _ = w.Write(hdr)
	rec := make([]byte, 16)
	for _, p := range pk {
		incl := uint32(len(p.data))
		orig := uint32(p.OrigLen)
		if orig < incl {
			orig = incl
		}
		binary.LittleEndian.PutUint32(rec[0:], uint32(p.ts.Unix()))
		binary.LittleEndian.PutUint32(rec[4:], uint32(p.ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:], incl)
		binary.LittleEndian.PutUint32(rec[12:], orig)
		_, _ = w.Write(rec)
		_, _ = w.Write(p.data)
	}
}

/* ---------- Interfaces ---------- */

type CapIface struct {
	Name     string   `json:"name"`
	Label    string   `json:"label,omitempty"`
	Engine   string   `json:"engine,omitempty"`
	MAC      string   `json:"mac"`
	IPs      []string `json:"ips"`
	Loopback bool     `json:"loopback"`
}

func buildIfaceList() (ifaces []CapIface, priv bool, hint string) {
	priv = isPrivileged()
	ifaces = []CapIface{}
	ifs, _ := net.Interfaces()

	if runtime.GOOS == "windows" {
		if etwAvailable() {
			ifaces = append(ifaces, CapIface{
				Name:     "etw:all",
				Label:    "Todas as interfaces [NDIS Nativo L2]",
				Engine:   "ndis_etw",
				IPs:      []string{},
				Loopback: false,
			})
		}

		var rawFallbacks []CapIface
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagUp == 0 {
				continue
			}
			ips := []string{}
			hasV4 := false
			addrs, _ := ifc.Addrs()
			for _, ad := range addrs {
				if ipn, ok := ad.(*net.IPNet); ok {
					ips = append(ips, ipn.IP.String())
					if ipn.IP.To4() != nil {
						hasV4 = true
					}
				}
			}
			isLoop := ifc.Flags&net.FlagLoopback != 0
			ipDesc := strings.Join(ips, ", ")
			if ipDesc == "" {
				ipDesc = "sem IP"
			}
			// ndiscap.sys (ETW) não captura a interface software de loopback do Windows.
			if etwAvailable() && !isLoop {
				ifaces = append(ifaces, CapIface{
					Name:     "etw:" + ifc.Name,
					Label:    fmt.Sprintf("%s [NDIS Nativo L2] — %s", ifc.Name, ipDesc),
					Engine:   "ndis_etw",
					MAC:      ifc.HardwareAddr.String(),
					IPs:      ips,
					Loopback: false,
				})
			}
			if !isLoop && hasV4 {
				rawFallbacks = append(rawFallbacks, CapIface{
					Name:     "raw:" + ifc.Name,
					Label:    fmt.Sprintf("%s [Raw IPv4 Nativo] — %s", ifc.Name, ipDesc),
					Engine:   "raw_socket",
					MAC:      ifc.HardwareAddr.String(),
					IPs:      ips,
					Loopback: false,
				})
			}
		}
		ifaces = append(ifaces, rawFallbacks...)

		if priv {
			hint = "Motor 100% nativo do Windows (NDIS-PacketCapture L2 embutido) — independente de Npcap, Wireshark ou qualquer programa externo."
		} else {
			hint = "Motor 100% nativo do Windows (NDIS-PacketCapture L2, sem programas externos). Execute o programa como Administrador para capturar pacotes."
		}
		return
	}

	if runtime.GOOS == "linux" {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagUp == 0 {
				continue
			}
			ips := []string{}
			addrs, _ := ifc.Addrs()
			for _, ad := range addrs {
				if ipn, ok := ad.(*net.IPNet); ok {
					ips = append(ips, ipn.IP.String())
				}
			}
			ipDesc := strings.Join(ips, ", ")
			if ipDesc == "" {
				ipDesc = "sem IP"
			}
			ifaces = append(ifaces, CapIface{
				Name:     ifc.Name,
				Label:    fmt.Sprintf("%s [AF_PACKET L2] — %s", ifc.Name, ipDesc),
				Engine:   "af_packet",
				MAC:      ifc.HardwareAddr.String(),
				IPs:      ips,
				Loopback: ifc.Flags&net.FlagLoopback != 0,
			})
		}
		if priv {
			hint = "Motor 100% nativo do Linux (AF_PACKET L2) — independente de programas externos."
		} else {
			hint = "Motor 100% nativo do Linux (AF_PACKET L2, sem programas externos). Execute com sudo ou: sudo setcap cap_net_raw,cap_net_admin=eip ./netscan"
		}
		return
	}

	hint = "A captura de pacotes está disponível apenas em Windows e Linux."
	return
}

/* ---------- API ---------- */

func (a *App) handleCapture(w http.ResponseWriter, r *http.Request, action string) {
	q := r.URL.Query()
	switch action {
	case "capture_ifaces":
		ifs, priv, hint := buildIfaceList()
		writeJSON(w, map[string]any{
			"ifaces":   ifs,
			"os":       runtime.GOOS,
			"native":   true,
			"is_admin": priv,
			"hint":     hint,
		})

	case "capture_start":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		var in struct {
			Iface   string `json:"iface"`
			Promisc bool   `json:"promisc"`
			BPF     string `json:"bpf"`
		}
		if err := jsonDecode(r, &in); err != nil || strings.TrimSpace(in.Iface) == "" {
			writeErr(w, "Escolha uma interface.")
			return
		}
		if err := cm.Start(in.Iface, in.Promisc, in.BPF); err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, map[string]any{"success": true, "gen": cm.Gen()})

	case "capture_stop":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		cm.Stop()
		writeJSON(w, map[string]bool{"success": true})

	case "capture_clear":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		gen := cm.Clear()
		writeJSON(w, map[string]any{"success": true, "gen": gen})

	case "capture_poll":
		since, _ := strconv.Atoi(q.Get("since"))
		writeJSON(w, cm.Poll(since))

	case "capture_packet":
		id, _ := strconv.Atoi(q.Get("id"))
		det, err := cm.Detail(id)
		if err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, det)

	case "capture_pcap":
		cm.WritePCAP(w)
	}
}
