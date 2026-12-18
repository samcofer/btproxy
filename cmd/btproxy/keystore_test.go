package main

import (
	"bytes"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yuzi-co/btproxy/internal/api"
)

func keyApp(t *testing.T, args ...string) *app {
	t.Helper()
	a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), args)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestKeySetup(t *testing.T) {
	if !api.Encryption {
		t.Skip("built without encryption")
	}
	raw := bytes.Repeat([]byte{9}, 32)
	b64 := base64.StdEncoding.EncodeToString(raw)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	config := filepath.Join(dir, "config.json")
	for _, c := range []struct {
		name    string
		args    []string
		env     string
		store   string // "file", "config" or "" for none
		fixed   bool
		wantKey bool
		err     bool
	}{
		{name: "off", args: []string{"-config", ""}},
		{name: "key file not there yet", args: []string{"-encryption-provision", "-encryption-key-file", keyFile, "-config", ""}, store: "file"},
		{name: "settings file", args: []string{"-encryption-provision", "-config", config}, store: "config"},
		{name: "nowhere to save", args: []string{"-encryption-provision", "-config", ""}, err: true},
		{name: "key on the command line", args: []string{"-encryption-provision", "-encryption-key", b64, "-config", config}, fixed: true, wantKey: true},
		{name: "key in the environment", args: []string{"-encryption-provision", "-config", config}, env: b64, fixed: true, wantKey: true},
		{name: "missing key file without provisioning", args: []string{"-encryption-key-file", keyFile, "-config", ""}, err: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BTPROXY_ENCRYPTION_KEY", c.env)
			a := keyApp(t, c.args...)
			key, store, fixed, err := a.keySetup()
			if (err != nil) != c.err {
				t.Fatalf("err %v", err)
			}
			if (key != nil) != c.wantKey || (fixed != "") != c.fixed {
				t.Errorf("key %x, fixed %q", key, fixed)
			}
			switch {
			case c.store == "" && store != nil:
				t.Errorf("store %+v, want none", store)
			case c.store == "file" && (store == nil || store.file != keyFile):
				t.Errorf("store %+v, want the key file", store)
			case c.store == "config" && (store == nil || store.settings != a || store.file != ""):
				t.Errorf("store %+v, want the settings file", store)
			}
		})
	}
}

// A key saved to the key file is what the next start reads; clearing removes the file.
func TestKeyStoreFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	raw := bytes.Repeat([]byte{5}, 32)
	s := &keyStore{file: path}
	if err := s.save(raw); err != nil {
		t.Fatal(err)
	}
	got, err := encryptionKey("", path, "", true)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("read back %x, %v", got, err)
	}
	if err := s.save(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("key file still there: %v", err)
	}
	if err := s.save(nil); err != nil {
		t.Fatalf("clearing again: %v", err)
	}
}

// The settings and key files are replaced whole and readable by their owner only, with no temporary file left.
// Whether the syncs keep them through a power cut cannot be tested here.
func TestWritePrivate(t *testing.T) {
	dir := t.TempDir()
	config, key := filepath.Join(dir, "config.json"), filepath.Join(dir, "key")
	raw := bytes.Repeat([]byte{4}, 32)
	for range 2 { // the second write replaces the first
		if err := saveConfig(config, map[string]string{"name": "btproxy-x"}); err != nil {
			t.Fatal(err)
		}
		if err := writeKeyFile(key, raw); err != nil {
			t.Fatal(err)
		}
	}
	if m, err := loadConfig(config); err != nil || m["name"] != "btproxy-x" {
		t.Fatalf("settings %v, %v", m, err)
	}
	if b, err := os.ReadFile(key); err != nil || string(b) != base64.StdEncoding.EncodeToString(raw)+"\n" {
		t.Fatalf("key file %q, %v", b, err)
	}
	for _, path := range []string{config, key} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", path, fi.Mode().Perm())
		}
		if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
			t.Errorf("%s.tmp left behind: %v", path, err)
		}
	}
}

// With $BTPROXY_ENCRYPTION_KEY set, clearing the stored key is refused and the stored key kept: the restart would
// otherwise come back with the environment's key, not without encryption as the client asked.
func TestKeyStoreClearWithEnvKey(t *testing.T) {
	if !api.Encryption {
		t.Skip("built without encryption")
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	stored := bytes.Repeat([]byte{7}, 32)
	if err := writeKeyFile(keyFile, stored); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BTPROXY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	a := keyApp(t, "-encryption-provision", "-encryption-key-file", keyFile, "-config", "")
	key, store, fixed, err := a.keySetup()
	if err != nil || store == nil || fixed != "" || !bytes.Equal(key, stored) {
		t.Fatalf("key %x, store %+v, fixed %q, err %v; want the key file's key, saved there", key, store, fixed, err)
	}
	if err := store.save(nil); err == nil {
		t.Fatal("clearing accepted although the environment's key would take over")
	}
	if got, err := encryptionKey("", keyFile, "", false); err != nil || !bytes.Equal(got, stored) {
		t.Fatalf("stored key %x, %v after a refused clear, want it kept", got, err)
	}
	if err := store.save(bytes.Repeat([]byte{4}, 32)); err != nil {
		t.Fatalf("a new key refused: %v", err)
	}
}

// A key saved to the settings file keeps the other settings.
func TestKeyStoreConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := saveConfig(path, map[string]string{"name": "btproxy-x"}); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte{6}, 32)
	s := &keyStore{settings: keyApp(t, "-config", path)}
	if err := s.save(raw); err != nil {
		t.Fatal(err)
	}
	m, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if m["name"] != "btproxy-x" || m["encryption-key"] != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("settings %v", m)
	}
	if err := s.save(nil); err != nil {
		t.Fatal(err)
	}
	if m, _ := loadConfig(path); m["encryption-key"] != "" || m["name"] != "btproxy-x" {
		t.Fatalf("after clearing %v", m)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), base64.StdEncoding.EncodeToString(raw)) {
		t.Fatal("key still in the file")
	}
}

// A settings page save in the second before the restart that applies a key from Home Assistant keeps the key:
// the page sends back the key the proxy runs with, and builds on the file as the key left it.
func TestKeyStoreConfigThenPageSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := saveConfig(path, map[string]string{"name": "btproxy-x"}); err != nil {
		t.Fatal(err)
	}
	a := keyApp(t, "-config", path)
	raw := bytes.Repeat([]byte{7}, 32)
	if err := (&keyStore{settings: a}).save(raw); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{"name": "btproxy-y", "encryption-key": a.flagValue("encryption-key")}
	if errs, _, err := (settingsPage{a}).Save(values); err != nil || len(errs) > 0 {
		t.Fatalf("save: %v %v", errs, err)
	}
	m, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if m["name"] != "btproxy-y" || m["encryption-key"] != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("settings %v", m)
	}
}

// A key from Home Assistant is saved, then the proxy restarts to apply it.
func TestSetKeyRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	a := keyApp(t, "-config", "")
	restarted := make(chan bool, 1)
	a.exit = func(_ string, restart bool) { restarted <- restart }
	if err := a.setKey(&keyStore{file: path})(bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	if !fileHasKey(path) {
		t.Fatal("key not saved before the restart")
	}
	select {
	case r := <-restarted:
		if !r {
			t.Fatal("stopped without restarting")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no restart")
	}
}
