package main

import (
	"github.com/yuzi-co/btproxy/internal/ble"
	"github.com/yuzi-co/btproxy/internal/bleadv"
	"github.com/yuzi-co/btproxy/internal/logx"
)

// startAdv opens the radio that puts advertisements on air and starts the scheduler that drives it. Home
// Assistant's ble_adv integration calls the proxy's adv_svc services with the packet a remote control would
// have sent, and the lamp or fan in range obeys it; the proxy sends that packet itself, as ESPHome's
// ble_adv_proxy component does over esp_ble_gap_*.
//
// An adapter that cannot advertise leaves the proxy serving as before: the API then lists no services, and
// the integration, which finds them by name, simply has nothing to call here.
//
// Off unless asked for: it lets an API client make the host transmit whatever it sends. Without an encryption
// key any host that can reach the API is such a client, which the log says.
func startAdv(log *logx.Logger, adapter ble.Adapter, enabled, encrypted bool) *bleadv.Transmitter {
	if !enabled {
		return nil
	}
	r, ok := adapter.(ble.AdvRadioer)
	if !ok {
		return nil
	}
	radio, err := r.AdvRadio()
	if err != nil {
		// Raw HCI sockets need CAP_NET_RAW, which a proxy running as an ordinary user does not have.
		log.Warn("no radio for BLE advertisements, Home Assistant cannot send them through this proxy", "err", err)
		return nil
	}
	if !encrypted {
		log.Warn("BLE advertisements without an encryption key: any host that can reach the API can make this one transmit; see -encryption-key-file")
	}
	t := bleadv.New(bleadv.Config{Log: log}, radio)
	go t.Run(nil) // until the process ends, which takes the advertisement with it
	// Which set of advertising commands the controller takes is worth saying: a controller that takes only
	// the extended ones sends the same packet on air, and this line is what tells them apart in a log.
	if m, ok := radio.(interface{ Advertising() string }); ok {
		log.Info("BLE advertisements can be sent for Home Assistant", "advertising", m.Advertising())
	} else {
		log.Info("BLE advertisements can be sent for Home Assistant")
	}
	return t
}
