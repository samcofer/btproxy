package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yuzi-co/btproxy/internal/jsonx"
)

// -status-file: the settings page's status, written to a file every few seconds for whatever cannot reach the
// settings page, such as the LuCI page, which reads it through rpcd. It goes when the proxy stops.

const statusInterval = 5 * time.Second

// statusFile is the file's content: the figures as numbers for scripts, and the settings page's lines in order.
type statusFile struct {
	Updated     int64      `json:"updated"` // Unix seconds
	Version     string     `json:"version,omitempty"`
	Clients     int        `json:"clients"`
	Connections int        `json:"connections"`
	AdvertRate  float64    `json:"advert_rate"`
	ScanFailed  bool       `json:"scan_failed"`
	Status      []statusKV `json:"status"`
}

type statusKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// json writes the file on one line.
func (f statusFile) json() []byte {
	status := make([]string, len(f.Status))
	for i, kv := range f.Status {
		status[i] = string(jsonx.Fields("", func(field func(key, raw string)) {
			field("key", jsonx.Quote(kv.Key))
			field("value", jsonx.Quote(kv.Value))
		}))
	}
	return jsonx.Fields("", func(field func(key, raw string)) {
		field("updated", strconv.FormatInt(f.Updated, 10))
		if f.Version != "" {
			field("version", jsonx.Quote(f.Version))
		}
		field("clients", strconv.Itoa(f.Clients))
		field("connections", strconv.Itoa(f.Connections))
		field("advert_rate", strconv.FormatFloat(f.AdvertRate, 'f', -1, 64))
		field("scan_failed", strconv.FormatBool(f.ScanFailed))
		field("status", "["+strings.Join(status, ",")+"]")
	})
}

// startStatusFile writes the status to path until the proxy stops, logging a failure once until it clears.
func (a *app) startStatusFile(path string) {
	a.statusMu.Lock()
	a.statusPath = path
	a.statusMu.Unlock()
	go a.writeStatusFiles(path)
}

func (a *app) writeStatusFiles(path string) {
	failing := false
	for {
		err := a.saveStatus()
		switch {
		case err != nil && !failing:
			a.log.Warn("status file", "path", path, "err", err)
		case err == nil && failing:
			a.log.Info("status file written again", "path", path)
		}
		failing = err != nil
		time.Sleep(statusInterval)
	}
}

// saveStatus replaces the status file, unless removeStatus has run.
func (a *app) saveStatus() error {
	st, _ := a.status()
	f := statusFile{Updated: time.Now().Unix(), Version: version, Clients: st.Clients, Connections: st.Connections,
		AdvertRate: float64(st.AdvertRate), ScanFailed: st.ScanFailed}
	for _, kv := range (settingsPage{a}).Status() {
		f.Status = append(f.Status, statusKV{kv.Key, kv.Value})
	}
	b := f.json()
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	if a.statusPath == "" {
		return nil
	}
	// Renamed into place, so a reader never sees half a file. Not synced: it is rewritten every few seconds,
	// and kept in RAM on OpenWrt.
	tmp, err := os.CreateTemp(filepath.Dir(a.statusPath), ".btproxy-status-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), a.statusPath)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// removeStatus deletes the status file for good: a stopped proxy has no status.
func (a *app) removeStatus() {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	if a.statusPath != "" {
		os.Remove(a.statusPath)
		a.statusPath = ""
	}
}
