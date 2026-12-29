package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type SnapshotMeta struct {
	ID      int64  `json:"id"`
	Room    string `json:"room"`
	SavedAt string `json:"saved_at"`
	Network string `json:"network"`
	Gateway string `json:"gateway"`
	Hosts   int    `json:"hosts"`
	Risks   int    `json:"risks"`
}

type RoomInfo struct {
	Room        string `json:"room"`
	Snapshots   int    `json:"snapshots"`
	LastSaved   string `json:"last_saved"`
	LastNetwork string `json:"last_network"`
}

type SnapshotDiff struct {
	PrevID   int64    `json:"prev_id"`
	PrevDate string   `json:"prev_date"`
	Novos    []string `json:"novos"`
	Sumiram  []string `json:"sumiram"`
}

type SnapshotDetail struct {
	Meta SnapshotMeta    `json:"meta"`
	Scan json.RawMessage `json:"scan"`
	Diff *SnapshotDiff   `json:"diff"`
}

const snapshotsSchema = `
CREATE TABLE IF NOT EXISTS snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	room TEXT NOT NULL,
	saved_at TEXT NOT NULL,
	network TEXT,
	gateway TEXT,
	hosts INTEGER,
	risks INTEGER,
	data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_room ON snapshots(room, id);`

func (a *App) openDB() (*sql.DB, error) {
	db, err := sql.Open("sqlite", a.path("security-history.db"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func (a *App) snapshotsDB() (*sql.DB, error) {
	db, err := a.openDB()
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(snapshotsSchema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func cleanRoom(s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "", errors.New("Informe o nome da sala.")
	}
	if utf8.RuneCountInString(s) > 80 {
		return "", errors.New("O nome da sala pode ter no máximo 80 caracteres.")
	}
	return s, nil
}

func (a *App) saveSnapshot(room string, scan *ScanResponse) (*SnapshotMeta, error) {
	room, err := cleanRoom(room)
	if err != nil {
		return nil, err
	}
	if scan == nil || len(scan.Devices) == 0 {
		return nil, errors.New("Não há dados de scan para guardar. Faça um scan primeiro.")
	}
	risks := 0
	for _, d := range scan.Devices {
		risks += len(d.Vulnerabilities)
	}
	data, err := json.Marshal(scan)
	if err != nil {
		return nil, err
	}
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()

	m := &SnapshotMeta{
		Room: room, SavedAt: time.Now().Format("2006-01-02 15:04:05"),
		Network: scan.Network, Gateway: scan.Gateway, Hosts: len(scan.Devices), Risks: risks,
	}
	res, err := db.Exec(`INSERT INTO snapshots (room, saved_at, network, gateway, hosts, risks, data) VALUES (?,?,?,?,?,?,?)`,
		m.Room, m.SavedAt, m.Network, m.Gateway, m.Hosts, m.Risks, string(data))
	if err != nil {
		return nil, err
	}
	m.ID, _ = res.LastInsertId()
	return m, nil
}

func (a *App) listRooms() ([]RoomInfo, error) {
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`
		SELECT s.room, COUNT(*), MAX(s.saved_at),
		       COALESCE((SELECT network FROM snapshots x WHERE x.room = s.room ORDER BY x.id DESC LIMIT 1), '')
		FROM snapshots s GROUP BY s.room ORDER BY MAX(s.id) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RoomInfo{}
	for rows.Next() {
		var r RoomInfo
		if err := rows.Scan(&r.Room, &r.Snapshots, &r.LastSaved, &r.LastNetwork); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (a *App) listSnapshots(room string) ([]SnapshotMeta, error) {
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`
		SELECT id, room, saved_at, COALESCE(network,''), COALESCE(gateway,''), COALESCE(hosts,0), COALESCE(risks,0)
		FROM snapshots WHERE room = ? ORDER BY id DESC`, room)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SnapshotMeta{}
	for rows.Next() {
		var m SnapshotMeta
		if err := rows.Scan(&m.ID, &m.Room, &m.SavedAt, &m.Network, &m.Gateway, &m.Hosts, &m.Risks); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func ipsOf(data string) map[string]bool {
	var v struct {
		Devices []struct {
			IP string `json:"ip"`
		} `json:"devices"`
	}
	set := map[string]bool{}
	if json.Unmarshal([]byte(data), &v) == nil {
		for _, d := range v.Devices {
			set[d.IP] = true
		}
	}
	return set
}

func (a *App) getSnapshot(id int64) (*SnapshotDetail, error) {
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()

	var m SnapshotMeta
	var data string
	err = db.QueryRow(`
		SELECT id, room, saved_at, COALESCE(network,''), COALESCE(gateway,''), COALESCE(hosts,0), COALESCE(risks,0), data
		FROM snapshots WHERE id = ?`, id).Scan(&m.ID, &m.Room, &m.SavedAt, &m.Network, &m.Gateway, &m.Hosts, &m.Risks, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("Registo não encontrado.")
	}
	if err != nil {
		return nil, err
	}
	det := &SnapshotDetail{Meta: m, Scan: json.RawMessage(data)}

	var pid int64
	var pdate, pdata string
	if err := db.QueryRow(`SELECT id, saved_at, data FROM snapshots WHERE room = ? AND id < ? ORDER BY id DESC LIMIT 1`,
		m.Room, id).Scan(&pid, &pdate, &pdata); err == nil {
		cur, prev := ipsOf(data), ipsOf(pdata)
		diff := &SnapshotDiff{PrevID: pid, PrevDate: pdate, Novos: []string{}, Sumiram: []string{}}
		for ip := range cur {
			if !prev[ip] {
				diff.Novos = append(diff.Novos, ip)
			}
		}
		for ip := range prev {
			if !cur[ip] {
				diff.Sumiram = append(diff.Sumiram, ip)
			}
		}
		sortIPs(diff.Novos)
		sortIPs(diff.Sumiram)
		det.Diff = diff
	}
	return det, nil
}

func (a *App) deleteSnapshot(id int64) error {
	db, err := a.snapshotsDB()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`DELETE FROM snapshots WHERE id = ?`, id)
	return err
}

func (a *App) renameRoom(oldName, newName string) (string, error) {
	newName, err := cleanRoom(newName)
	if err != nil {
		return "", err
	}
	db, err := a.snapshotsDB()
	if err != nil {
		return "", err
	}
	defer db.Close()
	_, err = db.Exec(`UPDATE snapshots SET room = ? WHERE room = ?`, newName, strings.TrimSpace(oldName))
	return newName, err
}

// IPs que já apareceram em qualquer registo (snapshot) da sala.
func (a *App) roomIPs(room string) ([]string, error) {
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT data FROM snapshots WHERE room = ?`, room)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		for ip := range ipsOf(data) {
			set[ip] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(set))
	for ip := range set {
		out = append(out, ip)
	}
	sortIPs(out)
	return out, nil
}

// Apaga o histórico de sites. Com room vazio apaga tudo; com room, só o dos IPs dessa sala.
// Também limpa a memória do monitor DNS, senão o próximo flush voltaria a gravar os dados.
// Devolve quantos registos foram apagados.
func (a *App) clearSiteLog(room string) (int64, error) {
	var ips []string
	if room != "" {
		var err error
		if ips, err = a.roomIPs(room); err != nil {
			return 0, err
		}
	}

	flushMu.Lock()
	defer flushMu.Unlock()

	db, err := a.openDB()
	if err != nil {
		return 0, err
	}
	defer db.Close()
	if _, err := db.Exec(siteVisitsSchema); err != nil {
		return 0, err
	}

	if room == "" {
		dnsMu.Lock()
		dnsMap = map[string]map[string]*SiteVisit{}
		dnsMu.Unlock()
		res, err := db.Exec(`DELETE FROM site_visits`)
		if err != nil {
			return 0, err
		}
		_, _ = db.Exec(`DROP TABLE IF EXISTS site_log`) // tabela antiga, já não usada
		n, _ := res.RowsAffected()
		return n, nil
	}

	dnsMu.Lock()
	for _, ip := range ips {
		delete(dnsMap, ip)
	}
	dnsMu.Unlock()

	var total int64
	for start := 0; start < len(ips); start += 500 {
		end := start + 500
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		res, err := db.Exec(`DELETE FROM site_visits WHERE ip IN (`+ph+`)`, args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

func sortIPs(l []string) {
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && ipSortKey(l[j]) < ipSortKey(l[j-1]); j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
}

type KnownDevice struct {
	IP       string          `json:"ip"`
	LastSeen string          `json:"last_seen"`
	Device   json.RawMessage `json:"device"`
}

func (a *App) roomKnown(room string) ([]KnownDevice, error) {
	db, err := a.snapshotsDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT saved_at, data FROM snapshots WHERE room = ? ORDER BY id DESC LIMIT 30`, room)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []KnownDevice{}
	seen := map[string]bool{}
	for rows.Next() {
		var at, data string
		if err := rows.Scan(&at, &data); err != nil {
			return nil, err
		}
		var v struct {
			Devices []json.RawMessage `json:"devices"`
		}
		if json.Unmarshal([]byte(data), &v) != nil {
			continue
		}
		for _, raw := range v.Devices {
			var h struct {
				IP string `json:"ip"`
			}
			if json.Unmarshal(raw, &h) != nil || h.IP == "" || seen[h.IP] {
				continue
			}
			seen[h.IP] = true
			out = append(out, KnownDevice{IP: h.IP, LastSeen: at, Device: raw})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return ipSortKey(out[i].IP) < ipSortKey(out[j].IP) })
	return out, nil
}