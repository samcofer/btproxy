package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"maps"
	"os"
	"time"

	"github.com/yuzi-co/btproxy/internal/api"
)

// keyRestartDelay leaves time for the answer to reach Home Assistant before the restart that applies a key it set.
const keyRestartDelay = time.Second

// keyStore saves an API encryption key Home Assistant sets, with -encryption-provision: to the key file if one is
// named, else to the settings file. The proxy reads it from there when it restarts.
type keyStore struct {
	file     string // -encryption-key-file
	settings *app   // saves to the settings file, when there is no key file
	// envKey is set when $BTPROXY_ENCRYPTION_KEY holds a key too. The stored key wins over it, but clearing the
	// stored one would bring it back at the restart: a client asking for no encryption would get that key instead.
	envKey bool
}

// keySetup reads the API key and decides where a key from Home Assistant goes. A nil store refuses keys from
// Home Assistant: without -encryption-provision, or with a key given by -encryption-key on the command line or by
// $BTPROXY_ENCRYPTION_KEY, which the proxy cannot change. Then fixed says why.
func (a *app) keySetup() (key []byte, store *keyStore, fixed string, err error) {
	provision := a.boolean("encryption-provision")
	file := a.str("encryption-key-file")
	env := os.Getenv("BTPROXY_ENCRYPTION_KEY")
	// With provisioning, a key file that does not exist yet is where the first key goes.
	key, err = encryptionKey(a.str("encryption-key"), file, env, provision)
	if err != nil || !provision {
		return key, nil, "", err
	}
	switch {
	case !api.Encryption:
		return nil, nil, "", errors.New("-encryption-provision is set, but this build has no encryption (built with -tags nonoise)")
	case a.cmdline["encryption-key"]:
		return key, nil, "the key is given by -encryption-key on the command line", nil
	case env != "" && a.str("encryption-key") == "" && (file == "" || !fileHasKey(file)):
		return key, nil, "the key is given by $BTPROXY_ENCRYPTION_KEY", nil
	case file != "":
		return key, &keyStore{file: file, envKey: env != ""}, "", nil
	case a.configPath != "":
		return key, &keyStore{settings: a, envKey: env != ""}, "", nil
	}
	return nil, nil, "", errors.New("-encryption-provision needs -encryption-key-file or a settings file (-config) to save the key in")
}

// fileHasKey tells whether the key file holds something, so that the key comes from it.
func fileHasKey(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && len(bytes.TrimSpace(b)) > 0
}

// save stores key, or removes the stored one for nil.
func (k *keyStore) save(key []byte) error {
	if key == nil && k.envKey {
		return errors.New("clearing the key would apply the one in $BTPROXY_ENCRYPTION_KEY: unset it first")
	}
	if k.file != "" {
		return writeKeyFile(k.file, key)
	}
	return k.settings.saveKey(key)
}

// saveKey sets the key in the settings file, or removes it for nil. Like the settings page's Save, it holds mu
// and builds on config, so that neither writer drops the other's change or removes its temporary file.
func (a *app) saveKey(key []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg := maps.Clone(a.config)
	if key == nil {
		delete(cfg, "encryption-key")
	} else {
		cfg["encryption-key"] = base64.StdEncoding.EncodeToString(key)
	}
	if err := saveConfig(a.configPath, cfg); err != nil {
		return err
	}
	a.config = cfg
	return nil
}

// writeKeyFile writes the key in base64 to a file readable by its owner only, or removes the file for nil.
func writeKeyFile(path string, key []byte) error {
	if key == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writePrivate(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"))
}

// setKey is api.Config.SetKey: it saves the key and restarts the proxy, which then reads it.
func (a *app) setKey(store *keyStore) func([]byte) error {
	return func(key []byte) error {
		if err := store.save(key); err != nil {
			return err
		}
		time.AfterFunc(keyRestartDelay, func() { a.stop("encryption key changed by a client", true) })
		return nil
	}
}
