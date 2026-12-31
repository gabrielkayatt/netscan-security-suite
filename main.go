package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed index.html
var indexHTML []byte

//go:embed assets
var assetsFS embed.FS

type App struct {
	dir    string
	scanMu sync.Mutex
	namesM sync.Mutex
	oui    *OUI
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, msg string) {
	writeJSON(w, map[string]string{"error": msg})
}

func (a *App) api(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch q.Get("action") {

	case "capture_ifaces", "capture_start", "capture_stop", "capture_clear", "capture_poll", "capture_packet", "capture_pcap":
		a.handleCapture(w, r, q.Get("action"))

	case "traffic", "all_device_traffic", "device_traffic":
		a.handleTraffic(w, r, q.Get("action"))

	case "portscan_start", "portscan_status", "portscan_stop":
		a.handlePortScan(w, r, q.Get("action"))

	case "site_log":
		writeJSON(w, a.siteLog(strings.TrimSpace(q.Get("ip")), strings.TrimSpace(q.Get("room"))))

	case "clear_site_log":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		// ?room=Sala apaga só os sites dessa sala; sem room apaga tudo.
		n, err := a.clearSiteLog(strings.TrimSpace(q.Get("room")))
		if err != nil {
			writeErr(w, "Erro ao limpar histórico: "+err.Error())
			return
		}
		writeJSON(w, map[string]any{"success": true, "deleted": n})

	case "ai_advise":
		a.handleAIAdvise(w, r)

	case "save_name":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		var in struct {
			IP   string `json:"ip"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || net.ParseIP(in.IP) == nil {
			writeErr(w, "IP inválido.")
			return
		}
		if err := a.saveName(in.IP, strings.TrimSpace(in.Name)); err != nil {
			writeErr(w, "Não foi possível guardar o nome: "+err.Error())
			return
		}
		writeJSON(w, map[string]bool{"success": true})

	case "ping":
		var ips []string
		seen := map[string]bool{}
		for _, s := range strings.Split(q.Get("ips"), ",") {
			s = strings.TrimSpace(s)
			if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
		}
		if len(ips) == 0 {
			writeErr(w, "Nenhum IP válido para pingar.")
			return
		}
		if len(ips) > 254 {
			ips = ips[:254]
		}
		count, _ := strconv.Atoi(q.Get("count"))
		if count < 1 {
			count = 4
		}
		if count > 10 {
			count = 10
		}
		writeJSON(w, map[string]any{"results": pingMany(ips, count)})

	case "save_snapshot":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
		var in struct {
			Room string        `json:"room"`
			Scan *ScanResponse `json:"scan"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeErr(w, "Dados inválidos: "+err.Error())
			return
		}
		meta, err := a.saveSnapshot(in.Room, in.Scan)
		if err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, map[string]any{"success": true, "snapshot": meta})

	case "list_rooms":
		rooms, err := a.listRooms()
		if err != nil {
			writeErr(w, "Erro ao ler salas: "+err.Error())
			return
		}
		writeJSON(w, map[string]any{"rooms": rooms})

	case "list_snapshots":
		room := strings.TrimSpace(q.Get("room"))
		if room == "" {
			writeErr(w, "Informe a sala.")
			return
		}
		list, err := a.listSnapshots(room)
		if err != nil {
			writeErr(w, "Erro ao ler histórico: "+err.Error())
			return
		}
		writeJSON(w, map[string]any{"room": room, "snapshots": list})

	case "room_known":
		room := strings.TrimSpace(q.Get("room"))
		if room == "" {
			writeErr(w, "Informe a sala.")
			return
		}
		known, err := a.roomKnown(room)
		if err != nil {
			writeErr(w, "Erro ao ler histórico: "+err.Error())
			return
		}
		writeJSON(w, map[string]any{"known": known})

	case "get_snapshot":
		id, _ := strconv.ParseInt(q.Get("id"), 10, 64)
		det, err := a.getSnapshot(id)
		if err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, det)

	case "delete_snapshot":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		var in struct {
			ID int64 `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ID <= 0 {
			writeErr(w, "ID inválido.")
			return
		}
		if err := a.deleteSnapshot(in.ID); err != nil {
			writeErr(w, "Não foi possível apagar: "+err.Error())
			return
		}
		writeJSON(w, map[string]bool{"success": true})

	case "rename_room":
		if r.Method != http.MethodPost {
			writeErr(w, "Use POST.")
			return
		}
		var in struct {
			Old string `json:"old"`
			New string `json:"new"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Old) == "" {
			writeErr(w, "Dados inválidos.")
			return
		}
		name, err := a.renameRoom(in.Old, in.New)
		if err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, map[string]any{"success": true, "room": name})

	default:
		if !a.scanMu.TryLock() {
			writeErr(w, "Já existe um scan em andamento. Aguarde terminar.")
			return
		}
		defer a.scanMu.Unlock()
		res, err := a.runScan(strings.TrimSpace(q.Get("target")), strings.TrimSpace(q.Get("ports")))
		if err != nil {
			writeErr(w, err.Error())
			return
		}
		writeJSON(w, res)
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "endereço de escuta")
	dir := flag.String("data", ".", "pasta dos ficheiros de dados")
	flag.Parse()

	abs, _ := filepath.Abs(*dir)
	if err := os.MkdirAll(abs, 0755); err != nil {
		log.Fatal(err)
	}
	app := &App{dir: abs, oui: newOUI(filepath.Join(abs, "oui-cache.json"))}

	startDNSMonitor(app)

	mux := http.NewServeMux()
	mux.HandleFunc("/api", app.api)
	assetServer := http.FileServer(http.FS(assetsFS))
	mux.HandleFunc("/assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		assetServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	srv := &http.Server{Addr: *addr, Handler: mux}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("Encerrando com segurança...")
		cm.Stop()
		stopDNSMonitor()
		flushDNS(app)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("Security Suite a correr em http://%s (dados em %s)", *addr, abs)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	cm.Stop()
	stopDNSMonitor()
	flushDNS(app)
}