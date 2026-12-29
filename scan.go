package main

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type portInfo struct {
	Port int
	Name string
}

var targetPorts = []portInfo{
	{21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"}, {53, "DNS"},
	{80, "HTTP"}, {110, "POP3"}, {135, "RPC"}, {139, "NetBIOS"}, {443, "HTTPS"},
	{445, "SMB"}, {1433, "MSSQL"}, {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"},
	{5900, "VNC"}, {6379, "Redis"}, {8080, "HTTP-Alt"}, {8443, "HTTPS-Alt"}, {27017, "MongoDB"},
}

type PortDetail struct {
	Porta   int    `json:"porta"`
	Service string `json:"service"`
	Banner  string `json:"banner"`
}

type Vuln struct {
	ID       string `json:"id"`
	CVE      string `json:"cve"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Desc     string `json:"desc"`
	Porta    int    `json:"porta"`
	Service  string `json:"service"`
	Banner   string `json:"banner"`
}

type Device struct {
	IP              string       `json:"ip"`
	MAC             string       `json:"mac"`
	Vendor          string       `json:"vendor"`
	Hostname        string       `json:"hostname"`
	CustomName      string       `json:"custom_name"`
	TTL             *int         `json:"ttl"`
	OS              string       `json:"os"`
	Tipo            string       `json:"tipo"`
	Ports           []int        `json:"ports"`
	PortDetails     []PortDetail `json:"port_details"`
	Vulnerabilities []Vuln       `json:"vulnerabilities"`
	IsGateway       bool         `json:"isGateway"`
	Ping            *PingResult  `json:"ping,omitempty"` // preenchido só ao salvar snapshot
}

type ScanResponse struct {
	Network string   `json:"network"`
	Gateway string   `json:"gateway"`
	ScanMs  int64    `json:"scan_ms"`
	Devices []Device `json:"devices"`
}

var nvts = map[int]Vuln{
	445:  {ID: "NVT-88392", CVE: "CVE-2017-0144", Name: "SMBv1 EternalBlue", Severity: "Alto", Desc: "Protocolo legado SMBv1 com risco de execução remota."},
	3389: {ID: "NVT-11450", CVE: "CVE-2019-0708", Name: "RDP BlueKeep", Severity: "Alto", Desc: "Serviço de Área de Trabalho Remota exposto."},
	21:   {ID: "NVT-44021", CVE: "CVE-2011-2523", Name: "vsftpd Backdoor", Severity: "Alto", Desc: "Porta FTP ativa com indício de versão vulnerável."},
	6379: {ID: "NVT-90211", CVE: "CVE-2022-0543", Name: "Redis Unauthorized Access", Severity: "Alto", Desc: "Base de dados Redis acessível sem autenticação na rede."},
}

func mapVulns(ports []PortDetail) []Vuln {
	vs := []Vuln{}
	for _, p := range ports {
		if v, ok := nvts[p.Porta]; ok {
			v.Porta, v.Service, v.Banner = p.Porta, p.Service, p.Banner
			vs = append(vs, v)
		}
	}
	return vs
}

func reverseDNS(ips []string) map[string]string {
	res := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	r := &net.Resolver{}
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			if names, err := r.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
				mu.Lock()
				res[ip] = strings.TrimSuffix(names[0], ".")
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	return res
}

// Detecta o sistema operacional combinando sinais (do mais ao menos confiável):
// 1) banners dos serviços  2) portas típicas  3) TTL do ping (só como último recurso).
func detectOS(ttl *int, pd []PortDetail) (name, family string) {
	has := map[int]bool{}
	var sb strings.Builder
	for _, p := range pd {
		has[p.Porta] = true
		sb.WriteString(strings.ToLower(p.Banner))
		sb.WriteByte(' ')
	}
	b := sb.String()

	if strings.Contains(b, "for_windows") || strings.Contains(b, "microsoft") {
		return "Windows", "windows"
	}
	distros := []struct{ key, name string }{
		{"ubuntu", "Linux (Ubuntu)"}, {"debian", "Linux (Debian)"}, {"raspbian", "Linux (Raspbian)"},
		{"centos", "Linux (CentOS)"}, {"fedora", "Linux (Fedora)"}, {"red hat", "Linux (Red Hat)"},
		{"alpine", "Linux (Alpine)"}, {"openwrt", "Linux (OpenWrt)"},
	}
	for _, d := range distros {
		if strings.Contains(b, d.key) {
			return d.name, "linux"
		}
	}
	if has[3389] || has[135] {
		return "Windows", "windows"
	}
	if has[22] {
		return "Linux / Unix", "linux"
	}

	switch {
	case ttl == nil:
		return "Desconhecido (não responde ping)", ""
	case *ttl <= 64:
		return "Linux / Unix", "linux"
	case *ttl <= 128:
		return "Windows", "windows"
	}
	return "Dispositivo Especializado", ""
}

func ipSortKey(ip string) uint32 {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return 0
	}
	return uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])
}

func (a *App) runScan(target, portSpec string) (*ScanResponse, error) {
	portList, perr := parsePorts(portSpec)
	if perr != nil {
		return nil, perr
	}
	t0 := time.Now()
	local := localIPv4()

	// Define a rede: alvo informado > gateway real > IP local > padrão
	var base string
	if target != "" {
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("IP alvo inválido.")
		}
		base = ip.String()
	} else if gw := defaultGateway(); gw != "" {
		base = gw
	} else {
		for ip := range local {
			if !strings.HasPrefix(ip, "169.254.") {
				base = ip
				break
			}
		}
	}
	if base == "" {
		base = "192.168.1.1"
	}
	pp := strings.Split(base, ".")
	prefix := pp[0] + "." + pp[1] + "." + pp[2]
	gateway := prefix + ".1"

	all := make([]string, 0, 254)
	inNet := map[string]bool{}
	for i := 1; i < 255; i++ {
		ip := prefix + "." + strconv.Itoa(i)
		all = append(all, ip)
		inNet[ip] = true
	}

	// 1) Descoberta: ping paralelo + tabela ARP + este computador + gateway
	alive := pingSweep(all)
	arp := readARP()

	found := map[string]bool{gateway: true}
	for ip := range alive {
		found[ip] = true
	}
	for ip := range arp {
		if inNet[ip] {
			found[ip] = true
		}
	}
	for ip := range local {
		if inNet[ip] {
			found[ip] = true
		}
	}
	ips := make([]string, 0, len(found))
	for ip := range found {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ipSortKey(ips[i]) < ipSortKey(ips[j]) })

	macOf := func(ip string) string {
		if m := arp[ip]; m != "" {
			return m
		}
		return local[ip]
	}

	// 2) Portas, DNS reverso e fabricantes rodam ao mesmo tempo
	var (
		ports  map[string][]PortDetail
		hosts  map[string]string
		vendor map[string]string
		wg     sync.WaitGroup
	)
	macs := []string{}
	for _, ip := range ips {
		if m := macOf(ip); m != "" {
			macs = append(macs, m)
		}
	}
	wg.Add(3)
	go func() { defer wg.Done(); ports = scanPorts(ips, portList) }()
	go func() { defer wg.Done(); hosts = reverseDNS(ips) }()
	go func() { defer wg.Done(); vendor = a.oui.Resolve(macs, 5) }()
	wg.Wait()

	names := a.loadNames()

	devs := make([]Device, 0, len(ips))
	for _, ip := range ips {
		var ttl *int
		if v, ok := alive[ip]; ok {
			t := v
			ttl = &t
		}
		isGw := ip == gateway
		mac := macOf(ip)
		_, isLocal := local[ip]

		ven := vendor[mac]
		if isLocal {
			if ven == "" || ven == "Desconhecido" {
				ven = "Este computador"
			} else {
				ven = "Este computador · " + ven
			}
		}

		pd := ports[ip]
		if pd == nil {
			pd = []PortDetail{}
		}
		portNums := make([]int, 0, len(pd))
		for _, p := range pd {
			portNums = append(portNums, p.Porta)
		}

		osName, family := detectOS(ttl, pd)
		if isGw {
			osName = "Roteador / Linux"
		}

		tipo := "Computador"
		switch {
		case isGw:
			tipo = "Roteador"
		case macPrivate(mac):
			tipo = "Celular / Tablet"
		case family == "linux":
			tipo = "Servidor"
		}

		devs = append(devs, Device{
			IP: ip, MAC: mac, Vendor: ven, Hostname: hosts[ip], CustomName: names[ip],
			TTL: ttl, OS: osName, Tipo: tipo, Ports: portNums, PortDetails: pd,
			Vulnerabilities: mapVulns(pd), IsGateway: isGw,
		})
	}

	a.saveScanDB(devs)
	a.saveHistory(ips)

	return &ScanResponse{
		Network: prefix + ".0/24",
		Gateway: gateway,
		ScanMs:  time.Since(t0).Milliseconds(),
		Devices: devs,
	}, nil
}
