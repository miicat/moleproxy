package wireproxy

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/windtf/wireproxy/internal/mullvad"
	"golang.zx2c4.com/wireguard/device"
)

const (
	quantumHandshakeTimeout  = 15 * time.Second
	quantumKeepaliveInterval = 25 * time.Second
	quantumRetryInterval     = 30 * time.Second
)

var mullvadAPI = netip.MustParseAddrPort(mullvad.APIAddress)

func validateQuantumResistance(conf *DeviceConfig) error {
	if !conf.QuantumResistance {
		return nil
	}
	if len(conf.Peers) != 1 || conf.Peers[0].Endpoint == nil {
		return errors.New("QuantumResistance requires exactly one Mullvad peer with an Endpoint")
	}
	endpoint, err := netip.ParseAddrPort(*conf.Peers[0].Endpoint)
	if err != nil || endpoint.Port() == 0 {
		return errors.New("QuantumResistance requires a valid Mullvad peer Endpoint")
	}
	if !slices.ContainsFunc(conf.Endpoint, netip.Addr.Is4) {
		return errors.New("QuantumResistance requires an IPv4 Address to reach the Mullvad registration service")
	}
	return nil
}

func negotiateQuantumTunnel(ctx context.Context, conf *DeviceConfig, logger *device.Logger) (*DeviceConfig, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var privateKey [32]byte
	if len(conf.SecretKey) != hex.EncodedLen(len(privateKey)) {
		return nil, errors.New("invalid WireGuard private key for Mullvad registration")
	}
	if _, err := hex.Decode(privateKey[:], []byte(conf.SecretKey)); err != nil || privateKey == [32]byte{} {
		return nil, errors.New("invalid WireGuard private key for Mullvad registration")
	}
	parent, err := ecdh.X25519().NewPrivateKey(privateKey[:])
	clear(privateKey[:])
	if err != nil {
		return nil, fmt.Errorf("load WireGuard private key for Mullvad registration: %w", err)
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral WireGuard key: %w", err)
	}

	// The temporary device has its own netstack and can route only to the registration service.
	bootstrap := *conf
	bootstrap.ListenPort = nil
	bootstrap.DNS = nil
	bootstrap.Peers = []PeerConfig{conf.Peers[0]}
	bootstrap.Peers[0].KeepAlive = 0
	bootstrap.Peers[0].AllowedIPs = []netip.Prefix{netip.PrefixFrom(mullvadAPI.Addr(), 32)}
	setting, err := CreateIPCRequest(&bootstrap)
	if err != nil {
		return nil, err
	}
	dev, tnet, err := startWireguardDevice(setting, logger)
	if err != nil {
		return nil, fmt.Errorf("start Mullvad registration tunnel: %w", err)
	}
	defer dev.Close()

	psk, err := mullvad.RegisterPeer(ctx, func(ctx context.Context) (net.Conn, error) {
		return tnet.DialContextTCPAddrPort(ctx, mullvadAPI)
	}, parent.PublicKey().Bytes(), ephemeral.PublicKey().Bytes())
	if err != nil {
		return nil, fmt.Errorf("negotiate Mullvad post-quantum keys: %w", err)
	}
	defer clear(psk[:])

	upgraded := *conf
	upgraded.SecretKey = hex.EncodeToString(ephemeral.Bytes())
	upgraded.Peers = []PeerConfig{conf.Peers[0]}
	upgraded.Peers[0].PreSharedKey = hex.EncodeToString(psk[:])
	if len(upgraded.DNS) == 0 {
		upgraded.DNS = []netip.Addr{mullvadAPI.Addr()}
	}
	return &upgraded, nil
}

func quantumPeer(dev *device.Device, publicKey string) (*device.Peer, error) {
	var key device.NoisePublicKey
	if err := key.FromHex(publicKey); err != nil {
		return nil, err
	}
	peer := dev.LookupPeer(key)
	if peer == nil {
		return nil, errors.New("Mullvad peer is missing from the WireGuard device")
	}
	return peer, nil
}

func quantumHandshake(dev *device.Device) (int64, error) {
	state, err := dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			return strconv.ParseInt(value, 10, 64)
		}
	}
	return 0, errors.New("Mullvad peer handshake status is unavailable")
}

func waitForQuantumHandshake(ctx context.Context, dev *device.Device, publicKey string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, quantumHandshakeTimeout)
	defer cancel()
	peer, err := quantumPeer(dev, publicKey)
	if err != nil {
		return 0, err
	}
	peer.SendKeepalive()
	check := time.NewTicker(100 * time.Millisecond)
	defer check.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("wait for post-quantum WireGuard handshake: %w", err)
		}
		stamp, err := quantumHandshake(dev)
		if err != nil || stamp > 0 {
			return stamp, err
		}
		select {
		case <-ctx.Done():
		case <-check.C:
		}
	}
}

func maintainQuantumTunnel(ctx context.Context, conf *DeviceConfig, dev *device.Device, logger *device.Logger, lastHandshake int64) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-dev.Wait():
			cancel()
		}
	}()

	lastProgress := time.Now()
	interval := time.NewTicker(quantumKeepaliveInterval)
	defer interval.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-interval.C:
		}
		stamp, err := quantumHandshake(dev)
		if err == nil && stamp > 0 && stamp != lastHandshake {
			lastHandshake, lastProgress = stamp, time.Now()
		}
		// Keep idle peers rekeying. A peer with no new handshake within WireGuard's key lifetime
		// may have lost its registration, so establish a fresh ephemeral peer.
		if time.Since(lastProgress) < device.RejectAfterTime {
			if peer, err := quantumPeer(dev, conf.Peers[0].PublicKey); err == nil {
				peer.SendKeepalive()
			}
			continue
		}
		logger.Verbosef("Mullvad WireGuard handshake expired, negotiating a new ephemeral peer")
		for ctx.Err() == nil {
			stamp, err := reconnectQuantumTunnel(ctx, conf, dev, logger)
			if err == nil {
				lastHandshake, lastProgress = stamp, time.Now()
				break
			}
			if ctx.Err() == nil {
				logger.Errorf("Mullvad post-quantum reconnect failed: %v", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(quantumRetryInterval):
			}
		}
	}
}

func reconnectQuantumTunnel(ctx context.Context, conf *DeviceConfig, dev *device.Device, logger *device.Logger) (int64, error) {
	if err := dev.Down(); err != nil {
		return 0, err
	}
	upgraded, err := negotiateQuantumTunnel(ctx, conf, logger)
	if err != nil {
		return 0, err
	}
	setting, err := CreateIPCRequest(upgraded)
	if err != nil {
		return 0, err
	}
	// Replace the peer so no sessions, timers, or telemetry from the previous identity survive.
	if err := dev.IpcSet("replace_peers=true\n" + setting.IpcRequest); err != nil {
		return 0, err
	}
	if err := dev.Up(); err != nil {
		return 0, err
	}
	stamp, err := waitForQuantumHandshake(ctx, dev, upgraded.Peers[0].PublicKey)
	if err != nil {
		_ = dev.Down()
	}
	return stamp, err
}
