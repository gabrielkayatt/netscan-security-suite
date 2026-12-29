package main

// Contabilização real de tráfego por IP (alimentada pela captura de pacotes ativa).
// Restaura os endpoints api?action=traffic, all_device_traffic e device_traffic
// consumidos por index.html (que antes caíam no default e disparavam runScan!).

import (
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type DeviceTraffic struct {
	IP       string `json:"ip"`
	RxBytes  int64  `json:"rx_bytes"`
	TxBytes  int64  `json:"tx_bytes"`
	Packets  int64  `json:"packets"`
	LastSeen string `json:"last_seen"`
}

var (
	trafficMu  sync.Mutex
	trafficMap = map[string]*DeviceTraffic{}
)

func recordTraffic(srcIP, dstIP string, n int) {
	if n <= 0 {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	validSrc := net.ParseIP(srcIP) != nil
	validDst := net.ParseIP(dstIP) != nil
	if !validSrc && !validDst {
		return
	}
	trafficMu.Lock()
	defer trafficMu.Unlock()
	if validSrc {
		s := trafficMap[srcIP]
		if s == nil {
			s = &DeviceTraffic{IP: srcIP}
			trafficMap[srcIP] = s
		}
		s.TxBytes += int64(n)
		s.Packets++
		s.LastSeen = now
	}
	if validDst {
		d := trafficMap[dstIP]
		if d == nil {
			d = &DeviceTraffic{IP: dstIP}
			trafficMap[dstIP] = d
		}
		d.RxBytes += int64(n)
		d.Packets++
		d.LastSeen = now
	}
}

func snapshotTraffic() []DeviceTraffic {
	trafficMu.Lock()
	defer trafficMu.Unlock()
	out := make([]DeviceTraffic, 0, len(trafficMap))
	for _, v := range trafficMap {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].RxBytes + out[i].TxBytes) > (out[j].RxBytes + out[j].TxBytes)
	})
	return out
}

func (a *App) handleTraffic(w http.ResponseWriter, r *http.Request, action string) {
	running := cm.IsRunning()
	switch action {
	case "device_traffic":
		ip := strings.TrimSpace(r.URL.Query().Get("ip"))
		trafficMu.Lock()
		v := trafficMap[ip]
		var res DeviceTraffic
		if v != nil {
			res = *v
		} else {
			res = DeviceTraffic{IP: ip}
		}
		trafficMu.Unlock()
		writeJSON(w, map[string]any{
			"ip":         res.IP,
			"rx_bytes":   res.RxBytes,
			"tx_bytes":   res.TxBytes,
			"packets":    res.Packets,
			"last_seen":  res.LastSeen,
			"monitoring": running || res.Packets > 0,
		})

	case "traffic":
		list := snapshotTraffic()
		msg := ""
		if !running && len(list) == 0 {
			msg = "Inicie uma captura em \"🦈 Wireshark\" para contabilizar tráfego por IP em tempo real."
		}
		writeJSON(w, map[string]any{
			"traffic":    list,
			"monitoring": running || len(list) > 0,
			"error":      msg,
		})

	case "all_device_traffic":
		list := snapshotTraffic()
		msg := ""
		if !running && len(list) == 0 {
			msg = "Captura de tráfego inativa. Abra \"🦈 Wireshark\" e inicie a captura para medir o consumo por dispositivo."
		}
		writeJSON(w, map[string]any{
			"devices":    list,
			"monitoring": running || len(list) > 0,
			"error":      msg,
		})
	}
}
