package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

func (a *App) path(name string) string { return filepath.Join(a.dir, name) }

func (a *App) loadNames() map[string]string {
	a.namesM.Lock()
	defer a.namesM.Unlock()
	return a.loadNamesLocked()
}

func (a *App) loadNamesLocked() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(a.path("devices-names.json")); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (a *App) saveName(ip, name string) error {
	a.namesM.Lock()
	defer a.namesM.Unlock()
	m := a.loadNamesLocked()
	if name == "" {
		delete(m, ip)
	} else {
		m[ip] = name
	}
	b, _ := json.MarshalIndent(m, "", "    ")
	return os.WriteFile(a.path("devices-names.json"), b, 0o644)
}

func (a *App) saveHistory(ips []string) {
	b, _ := json.Marshal(ips)
	_ = os.WriteFile(a.path("network-history.json"), b, 0o644)
}

// Grava o scan no mesmo security-history.db usado pela versão PHP.
func (a *App) saveScanDB(devs []Device) {
	db, err := a.openDB()
	if err != nil {
		return
	}
	defer db.Close()

	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_date TEXT, ip TEXT, ports TEXT, risks_count INTEGER)`)
	if err != nil {
		return
	}
	have := map[string]bool{}
	if rows, err := db.Query(`PRAGMA table_info(scans)`); err == nil {
		for rows.Next() {
			var cid, notnull, pk int
			var name, typ string
			var dflt sql.NullString
			if rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk) == nil {
				have[name] = true
			}
		}
		rows.Close()
	}
	for _, c := range []string{"mac", "vendor"} {
		if !have[c] {
			_, _ = db.Exec(`ALTER TABLE scans ADD COLUMN ` + c + ` TEXT`)
		}
	}

	tx, err := db.Begin()
	if err != nil {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	for _, d := range devs {
		ports := ""
		for i, p := range d.Ports {
			if i > 0 {
				ports += ","
			}
			ports += itoa(p)
		}
		_, _ = tx.Exec(`INSERT INTO scans (scan_date, ip, ports, risks_count, mac, vendor) VALUES (?,?,?,?,?,?)`,
			now, d.IP, ports, len(d.Vulnerabilities), d.MAC, d.Vendor)
	}
	_ = tx.Commit()
}
