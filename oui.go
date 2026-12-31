package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func itoa(i int) string { return strconv.Itoa(i) }

type OUI struct {
	mu    sync.Mutex
	file  string
	cache map[string]string
}

func newOUI(file string) *OUI {
	o := &OUI{file: file, cache: map[string]string{}}
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			_ = json.Unmarshal(b, &o.cache)
		}
	}
	return o
}

var builtinOUI = map[string]string{
	"08:00:27": "VirtualBox (VM)", "0A:00:27": "VirtualBox (VM)",
	"00:0C:29": "VMware (VM)", "00:50:56": "VMware (VM)", "00:05:69": "VMware (VM)",
	"00:15:5D": "Microsoft Hyper-V (VM)", "52:54:00": "QEMU/KVM (VM)",
	"00:16:3E": "Xen (VM)", "00:1C:42": "Parallels (VM)",
}

func macPrivate(mac string) bool {
	if len(mac) < 8 {
		return false
	}
	if _, vm := builtinOUI[mac[:8]]; vm {
		return false
	}
	v, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && v&0x02 != 0
}

func (o *OUI) Resolve(macs []string, maxOnline int) map[string]string {
	out := map[string]string{}
	client := &http.Client{Timeout: 1000 * time.Millisecond}
	budgetCtx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	dirty := false
	first := true

	for _, mac := range macs {
		if mac == "" {
			continue
		}
		if v, ok := builtinOUI[mac[:min(8, len(mac))]]; ok {
			out[mac] = v
			continue
		}
		if macPrivate(mac) {
			out[mac] = "MAC privado (telemóvel/PC com MAC aleatório)"
			continue
		}
		key := mac[:8]
		o.mu.Lock()
		v := o.cache[key]
		o.mu.Unlock()
		if v != "" {
			out[mac] = v
			continue
		}
		out[mac] = "Desconhecido"
		if maxOnline <= 0 || budgetCtx.Err() != nil {
			continue
		}
		maxOnline--
		if !first {
			select {
			case <-time.After(400 * time.Millisecond):
			case <-budgetCtx.Done():
				continue
			}
		}
		first = false
		req, err := http.NewRequestWithContext(budgetCtx, http.MethodGet, "https://api.macvendors.com/"+url.PathEscape(mac), nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		name := strings.TrimSpace(string(b))
		if resp.StatusCode == 200 && name != "" && !strings.HasPrefix(name, "{") {
			o.mu.Lock()
			o.cache[key] = name
			o.mu.Unlock()
			out[mac] = name
			dirty = true
		}
	}
	if dirty && o.file != "" {
		o.mu.Lock()
		b, _ := json.MarshalIndent(o.cache, "", "  ")
		o.mu.Unlock()
		_ = os.WriteFile(o.file, b, 0644)
	}
	return out
}
