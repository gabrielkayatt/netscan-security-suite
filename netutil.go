package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

/* ---------- MAC ---------- */

func normalizeMAC(raw string) string {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 { // macOS omite zeros à esquerda
			p = "0" + p
		}
		if len(p) != 2 {
			return ""
		}
		parts[i] = strings.ToUpper(p)
	}
	mac := strings.Join(parts, ":")
	if mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "01:00:5E") {
		return ""
	}
	return mac
}

var reARP = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[-:][0-9a-fA-F]{1,2}){5})`)

// Tabela ARP do sistema: IP -> MAC (só hosts que já responderam a ARP).
func readARP() map[string]string {
	res := map[string]string{}

	if runtime.GOOS == "linux" {
		if f, err := os.Open("/proc/net/arp"); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Scan() // cabeçalho
			for sc.Scan() {
				c := strings.Fields(sc.Text())
				if len(c) >= 4 && c[2] != "0x0" {
					if m := normalizeMAC(c[3]); m != "" {
						res[c[0]] = m
					}
				}
			}
			return res
		}
	}

	args := []string{"-an"}
	if runtime.GOOS == "windows" {
		args = []string{"-a"}
	}
	out, _ := exec.Command("arp", args...).Output()
	for _, m := range reARP.FindAllStringSubmatch(string(out), -1) {
		if mac := normalizeMAC(m[2]); mac != "" {
			res[m[1]] = mac
		}
	}
	return res
}

/* ---------- Interfaces locais ---------- */

// IP IPv4 local -> MAC da interface (para identificar "este computador").
func localIPv4() map[string]string {
	res := map[string]string{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil {
				res[ipn.IP.String()] = normalizeMAC(ifc.HardwareAddr.String())
			}
		}
	}
	return res
}

/* ---------- Gateway ---------- */

var (
	reGwWin   = regexp.MustCompile(`0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\d{1,3}(?:\.\d{1,3}){3}`)
	reGwLinux = regexp.MustCompile(`default via (\d{1,3}(?:\.\d{1,3}){3})`)
	reGwMac   = regexp.MustCompile(`gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})`)
)

func defaultGateway() string {
	var out []byte
	var re *regexp.Regexp
	switch runtime.GOOS {
	case "windows":
		out, _ = exec.Command("route", "print", "0.0.0.0").Output()
		re = reGwWin
	case "darwin":
		out, _ = exec.Command("route", "-n", "get", "default").Output()
		re = reGwMac
	default:
		out, _ = exec.Command("ip", "route", "show", "default").Output()
		re = reGwLinux
	}
	if m := re.FindStringSubmatch(string(out)); m != nil {
		return m[1]
	}
	return ""
}

/* ---------- Ping ---------- */

type PingResult struct {
	IP        string   `json:"ip"`
	Online    bool     `json:"online"`
	Enviados  int      `json:"enviados"`
	Recebidos int      `json:"recebidos"`
	Perda     int      `json:"perda"`
	Min       *float64 `json:"min"`
	Avg       *float64 `json:"avg"`
	Max       *float64 `json:"max"`
	TTL       *int     `json:"ttl"`
}

var (
	reTTL  = regexp.MustCompile(`(?i)TTL=(\d+)`)
	reTime = regexp.MustCompile(`(?i)(?:time|tempo)\s*([=<])\s*([\d.,]+)\s*ms`)
	reBad  = regexp.MustCompile(`(?i)unreachable|inacess`)
)

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func pingHost(ip string, count int, waitMs int) PingResult {
	var args []string
	switch runtime.GOOS {
	case "windows":
		args = []string{"-n", strconv.Itoa(count), "-w", strconv.Itoa(waitMs), ip}
	case "darwin":
		args = []string{"-c", strconv.Itoa(count), "-W", strconv.Itoa(waitMs), ip}
	default:
		sec := (waitMs + 999) / 1000
		args = []string{"-c", strconv.Itoa(count), "-W", strconv.Itoa(sec), ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(count*(waitMs+1200)+2000)*time.Millisecond)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "ping", args...).Output()

	r := PingResult{IP: ip, Enviados: count}
	var times []float64
	for _, line := range strings.Split(string(out), "\n") {
		m := reTTL.FindStringSubmatch(line)
		if m == nil || reBad.MatchString(line) {
			continue
		}
		r.Recebidos++
		ttl, _ := strconv.Atoi(m[1])
		r.TTL = &ttl
		if t := reTime.FindStringSubmatch(line); t != nil {
			v := 1.0
			if t[1] != "<" {
				v, _ = strconv.ParseFloat(strings.Replace(t[2], ",", ".", 1), 64)
			}
			times = append(times, v)
		}
	}
	r.Online = r.Recebidos > 0
	r.Perda = int(float64(count-r.Recebidos)/float64(count)*100 + 0.5)
	if len(times) > 0 {
		mn, mx, sum := times[0], times[0], 0.0
		for _, v := range times {
			if v < mn {
				mn = v
			}
			if v > mx {
				mx = v
			}
			sum += v
		}
		a, b, c := round1(mn), round1(sum/float64(len(times))), round1(mx)
		r.Min, r.Avg, r.Max = &a, &b, &c
	}
	return r
}

func pingMany(ips []string, count int) []PingResult {
	out := make([]PingResult, len(ips))
	sem := make(chan struct{}, 200)
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = pingHost(ip, count, 1000)
		}(i, ip)
	}
	wg.Wait()
	return out
}

func pingSweep(ips []string) map[string]int {
	wait := 1000
	if runtime.GOOS == "windows" {
		wait = 150
	}
	alive := map[string]int{}
	var mu sync.Mutex
	sem := make(chan struct{}, 254)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			if r := pingHost(ip, 1, wait); r.Online && r.TTL != nil {
				mu.Lock()
				alive[ip] = *r.TTL
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	return alive
}