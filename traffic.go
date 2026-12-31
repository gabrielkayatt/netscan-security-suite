package main

// Contabilização real de tráfego por IP (alimentada pela captura de pacotes ativa).
// Evita dupla contagem no volume total, prioriza dispositivos da LAN no gráfico
// e impõe teto de memória.

import (
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxTrafficEntries = 4096

type DeviceTraffic struct {
	IP       string `json:"ip"`
	RxBytes  int64  `json:"rx_bytes"`
	TxBytes  int64  `json:"tx_bytes"`
	Packets  int64  `json:"packets"`
	LastSeen string `json:"last_seen"`
	isLAN    bool
}

var (
	trafficMu         sync.Mutex
	trafficMap        = map[string]*DeviceTraffic{}
	trafficTotalBytes int64
	trafficTotalRx    int64
	trafficTotalTx    int64
)

func isLocalOrPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsLoopback()
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()
}

func resetTraffic() {
	trafficMu.Lock()
	trafficMap = map[string]*DeviceTraffic{}
	trafficTotalBytes = 0
	trafficTotalRx = 0
	trafficTotalTx = 0
	trafficMu.Unlock()
}

func getOrCreateTrafficLocked(ipStr string, lan bool) *DeviceTraffic {
	v := trafficMap[ipStr]
	if v != nil {
		if lan {
			v.isLAN = true
		}
		return v
	}
	if len(trafficMap) >= maxTrafficEntries {
		// Se cheio, descarta primeiro um IP externo (não-LAN) para preservar dispositivos locais.
		for k, entry := range trafficMap {
			if !entry.isLAN {
				delete(trafficMap, k)
				break
			}
		}
		if len(trafficMap) >= maxTrafficEntries {
			return nil
		}
	}
	v = &DeviceTraffic{IP: ipStr, isLAN: lan}
	trafficMap[ipStr] = v
	return v
}

func recordTraffic(srcIP, dstIP string, n int) {
	if n <= 0 {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	parsedSrc := net.ParseIP(srcIP)
	parsedDst := net.ParseIP(dstIP)
	if parsedSrc == nil && parsedDst == nil {
		return
	}
	srcLAN := isLocalOrPrivateIP(parsedSrc)
	dstLAN := isLocalOrPrivateIP(parsedDst)

	trafficMu.Lock()
	defer trafficMu.Unlock()

	// Contabiliza o volume total UMA ÚNICA vez por pacote (sem dupla contagem).
	trafficTotalBytes += int64(n)
	if dstLAN && !srcLAN {
		trafficTotalRx += int64(n)
	} else if srcLAN && !dstLAN {
		trafficTotalTx += int64(n)
	} else if srcLAN && dstLAN {
		trafficTotalRx += int64(n)
		trafficTotalTx += int64(n)
	} else {
		trafficTotalRx += int64(n)
	}

	if parsedSrc != nil {
		if s := getOrCreateTrafficLocked(srcIP, srcLAN); s != nil {
			s.TxBytes += int64(n)
			s.Packets++
			s.LastSeen = now
		}
	}
	if parsedDst != nil {
		if d := getOrCreateTrafficLocked(dstIP, dstLAN); d != nil {
			d.RxBytes += int64(n)
			d.Packets++
			d.LastSeen = now
		}
	}
}

func snapshotTraffic(preferLAN bool) (list []DeviceTraffic, totalRx, totalTx, totalBytes int64) {
	trafficMu.Lock()
	defer trafficMu.Unlock()
	totalRx = trafficTotalRx
	totalTx = trafficTotalTx
	totalBytes = trafficTotalBytes

	hasLAN := false
	if preferLAN {
		for _, v := range trafficMap {
			if v.isLAN {
				hasLAN = true
				break
			}
		}
	}

	out := make([]DeviceTraffic, 0, len(trafficMap))
	for _, v := range trafficMap {
		if preferLAN && hasLAN && !v.isLAN {
			continue
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].RxBytes + out[i].TxBytes) > (out[j].RxBytes + out[j].TxBytes)
	})
	if len(out) > 64 {
		out = out[:64]
	}
	return out, totalRx, totalTx, totalBytes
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
		list, rx, tx, total := snapshotTraffic(true)
		msg := ""
		if !running && total == 0 {
			msg = "Inicie uma captura em \"🦈 Wireshark\" para contabilizar tráfego por IP em tempo real."
		}
		writeJSON(w, map[string]any{
			"traffic":        list,
			"total_rx_bytes": rx,
			"total_tx_bytes": tx,
			"total_bytes":    total,
			"monitoring":     running || total > 0,
			"error":          msg,
		})

	case "all_device_traffic":
		list, rx, tx, total := snapshotTraffic(true)
		msg := ""
		if !running && total == 0 {
			msg = "Captura de tráfego inativa. Abra \"🦈 Wireshark\" e inicie a captura para medir o consumo por dispositivo."
		}
		writeJSON(w, map[string]any{
			"devices":        list,
			"total_rx_bytes": rx,
			"total_tx_bytes": tx,
			"total_bytes":    total,
			"monitoring":     running || total > 0,
			"error":          msg,
		})
	}
}
