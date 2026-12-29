package main

import (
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
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &o.cache)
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
	client := &http.Client{Timeout: 1500 * time.Millisecond}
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
		if maxOnline <= 0 {
			continue
		}
		maxOnline--
		if !first {
			time.Sleep(1100 * time.Millisecond)
		}
		first = false
		resp, err := client.Get("https://api.macvendors.com/" + url.PathEscape(mac))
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
	if dirty {
		o.mu.Lock()
		b, _ := json.MarshalIndent(o.cache, "", "  ")
		o.mu.Unlock()
		_ = os.WriteFile(o.file, b, 0644)
	}
	return out
}