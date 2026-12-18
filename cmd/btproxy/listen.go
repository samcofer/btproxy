package main

import (
	"net"
	"time"

	"github.com/yuzi-co/btproxy/internal/api"
)

// listenRetry is the wait before each new try to bind a blocked API port; the last one repeats.
var listenRetry = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

// listenBlocked waits for addr, which failed to bind with err (listenRetryable), and returns its listener.
// Exiting instead would not help: the port stays taken (a Windows excluded range lasts until the next boot),
// and a service would be restarted over and over. The node shows as blocked in the tray and on the settings
// page meanwhile.
func (a *app) listenBlocked(node, addr string, err error) net.Listener {
	args := []any{"node", node, "listen", addr, "err", err}
	if hint := listenHint(err, addr); hint != "" {
		args = append(args, "hint", hint)
	}
	a.log.Error("API port blocked, trying again until it is free", args...)
	a.mu.Lock()
	a.blocked = append(a.blocked, addr)
	a.mu.Unlock()
	for i := 0; ; i++ {
		time.Sleep(listenRetry[min(i, len(listenRetry)-1)])
		l, err := net.Listen("tcp", addr)
		if err != nil {
			a.log.Debug("API port still blocked", "node", node, "listen", addr, "err", err)
			continue
		}
		a.mu.Lock()
		for j, b := range a.blocked {
			if b == addr {
				a.blocked = append(a.blocked[:j], a.blocked[j+1:]...)
				break
			}
		}
		a.mu.Unlock()
		return l
	}
}

// servers returns the API servers of the nodes that serve so far.
func (a *app) servers() []*api.Server {
	a.mu.Lock()
	defer a.mu.Unlock()
	var s []*api.Server
	for _, n := range a.nodes {
		s = append(s, n.srv)
	}
	return s
}

// blockedAddrs returns the API addresses that wait for their port.
func (a *app) blockedAddrs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.blocked...)
}
