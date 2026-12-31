package main

import (
	"context"
	"errors"
	"net"
	"sort"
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

// mapVulns diferencia vulnerabilidade confirmada por banner de simples exposição de serviço,
// evitando falsos positivos graves apenas por porta aberta.
func mapVulns(ports []PortDetail) []Vuln {
	vs := []Vuln{}
	for _, p := range ports {
		bl := strings.ToLower(p.Banner)
		var v *Vuln
		switch p.Porta {
		case 21:
			if strings.Contains(bl, "vsftpd 2.3.4") {
				v = &Vuln{ID: "NVT-44021", CVE: "CVE-2011-2523", Name: "vsftpd 2.3.4 Backdoor", Severity: "Alto", Desc: "Banner indica versão vsftpd 2.3.4 vulnerável a backdoor remoto."}
			} else {
				v = &Vuln{ID: "EXP-FTP", CVE: "EXPOSIÇÃO", Name: "FTP sem criptografia exposto", Severity: "Médio", Desc: "Porta FTP ativa transmite credenciais em texto claro. Prefira SFTP/FTPS."}
			}
		case 23:
			v = &Vuln{ID: "EXP-TELNET", CVE: "EXPOSIÇÃO", Name: "Telnet em texto claro exposto", Severity: "Alto", Desc: "Protocolo Telnet não usa criptografia. Substitua por SSH."}
		case 80:
			v = &Vuln{ID: "EXP-HTTP", CVE: "EXPOSIÇÃO", Name: "Serviço HTTP sem TLS", Severity: "Baixo", Desc: "Interface HTTP aberta sem criptografia. Considere redirecionar para HTTPS."}
		case 445:
			v = &Vuln{ID: "EXP-SMB", CVE: "EXPOSIÇÃO", Name: "Compartilhamento SMB exposto", Severity: "Médio", Desc: "Porta SMB aberta na rede local. Verifique se SMBv1 está desativado e patches (MS17-010) aplicados."}
		case 3389:
			v = &Vuln{ID: "EXP-RDP", CVE: "EXPOSIÇÃO", Name: "Área de Trabalho Remota (RDP) exposta", Severity: "Médio", Desc: "Serviço RDP acessível na rede. Garanta NLA ativado, senha forte e patches atualizados."}
		case 5900:
			v = &Vuln{ID: "EXP-VNC", CVE: "EXPOSIÇÃO", Name: "Serviço VNC exposto", Severity: "Médio", Desc: "Acesso gráfico VNC acessível na rede. Restrinja por firewall ou túnel SSH."}
		case 6379:
			v = &Vuln{ID: "EXP-REDIS", CVE: "EXPOSIÇÃO", Name: "Serviço Redis acessível na rede", Severity: "Alto", Desc: "Redis exposto fora de localhost. Valide exigência de autenticação (requirepass) e bind local."}
		}
		if v != nil {
			v.Porta, v.Service, v.Banner = p.Porta, p.Service, p.Banner
			vs = append(vs, *v)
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
	realGW := defaultGateway()

	// Define a rede: alvo informado > gateway real > IP local > padrão
	var base string
	if target != "" {
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("IP alvo inválido.")
		}
		base = ip.To4().String()
	} else if realGW != "" {
		base = realGW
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

	networkCIDR, all := subnetHostsFor(base)
	inNet := make(map[string]bool, len(all))
	for _, ip := range all {
		inNet[ip] = true
	}

	// Preserva o gateway real detectado quando ele pertence à sub-rede escaneada.
	gateway := ""
	if realGW != "" && inNet[realGW] {
		gateway = realGW
	} else if pp := strings.Split(base, "."); len(pp) == 4 {
		fallbackGW := pp[0] + "." + pp[1] + "." + pp[2] + ".1"
		if inNet[fallbackGW] {
			gateway = fallbackGW
		}
	}

	// 1) Descoberta: ping paralelo + tabela ARP + este computador + gateway real
	alive := pingSweep(all)
	arp := readARP()

	found := map[string]bool{}
	if gateway != "" && (gateway == realGW || arp[gateway] != "") {
		found[gateway] = true
	}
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
	if target != "" && inNet[base] {
		found[base] = true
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
	go func() { defer wg.Done(); vendor = a.oui.Resolve(macs, 3) }()
	wg.Wait()

	names := a.loadNames()

	devs := make([]Device, 0, len(ips))
	for _, ip := range ips {
		var ttl *int
		if v, ok := alive[ip]; ok {
			t := v
			ttl = &t
		}
		isGw := gateway != "" && ip == gateway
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

	if gateway == "" {
		gateway = base
	}
	return &ScanResponse{
		Network: networkCIDR,
		Gateway: gateway,
		ScanMs:  time.Since(t0).Milliseconds(),
		Devices: devs,
	}, nil
}
