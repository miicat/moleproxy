package moleproxy

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mceliece/mceliece460896"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/miicat/moleproxy/internal/mullvad"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"google.golang.org/grpc"
)

const zeroWireGuardKey = "0000000000000000000000000000000000000000000000000000000000000000"

type testMullvadRelay struct {
	mullvad.UnimplementedEphemeralPeerServer
	dev           *device.Device
	parent        string
	registrations chan string
	wrongPSK      bool
}

func (r *testMullvadRelay) RegisterPeerV1(_ context.Context, req *mullvad.EphemeralPeerRequestV1) (*mullvad.EphemeralPeerResponseV1, error) {
	ephemeral := hex.EncodeToString(req.GetWgEphemeralPeerPubkey())
	if hex.EncodeToString(req.GetWgParentPubkey()) != r.parent || len(ephemeral) != 64 || ephemeral == r.parent {
		return nil, fmt.Errorf("invalid parent or ephemeral public key")
	}
	keys := req.GetPostQuantum().GetKemPubkeys()
	if len(keys) != 2 || keys[0].GetAlgorithmName() != "Classic-McEliece-460896f-round3" || keys[1].GetAlgorithmName() != "ML-KEM-1024" {
		return nil, fmt.Errorf("unexpected KEM selection")
	}
	var psk [32]byte
	out := &mullvad.PostQuantumResponseV1{}
	for i, scheme := range []kem.Scheme{mceliece460896.Scheme(), mlkem1024.Scheme()} {
		public, err := scheme.UnmarshalBinaryPublicKey(keys[i].GetKeyData())
		if err != nil {
			return nil, err
		}
		ciphertext, secret, err := scheme.Encapsulate(public)
		if err != nil {
			return nil, err
		}
		out.Ciphertexts = append(out.Ciphertexts, ciphertext)
		for j := range psk {
			psk[j] ^= secret[j]
		}
	}
	if r.wrongPSK {
		psk[0] ^= 1
	}
	// The temporary tunnel must retain the route while gRPC delivers its reply.
	if err := r.dev.IpcSet(fmt.Sprintf("public_key=%s\npreshared_key=%x\n", ephemeral, psk)); err != nil {
		return nil, err
	}
	r.registrations <- ephemeral
	return &mullvad.EphemeralPeerResponseV1{PostQuantum: out}, nil
}

func newTestMullvadRelay(t *testing.T, wrongPSK bool) (*testMullvadRelay, *Configuration, *netstack.Net) {
	t.Helper()
	parentKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relayKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Configuration{
		Device: &DeviceConfig{
			SecretKey:         hex.EncodeToString(parentKey.Bytes()),
			Endpoint:          []netip.Addr{netip.MustParseAddr("10.64.1.2")},
			MTU:               1420,
			QuantumResistance: true,
		},
		Resolve: &ResolveConfig{ResolveStrategy: "auto"},
	}
	parent := hex.EncodeToString(parentKey.PublicKey().Bytes())
	setting, err := CreateIPCRequest(&DeviceConfig{
		SecretKey: hex.EncodeToString(relayKey.Bytes()),
		Endpoint:  []netip.Addr{mullvadAPI.Addr()},
		MTU:       1420,
		Peers: []PeerConfig{{
			PublicKey:    parent,
			PreSharedKey: zeroWireGuardKey,
			AllowedIPs:   []netip.Prefix{netip.PrefixFrom(client.Device.Endpoint[0], 32)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, tnet, err := startWireguardDevice(setting, device.NewLogger(device.LogLevelSilent, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var endpoint string
	for line := range strings.SplitSeq(state, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			endpoint = "127.0.0.1:" + port
			break
		}
	}
	if endpoint == "" {
		t.Fatal("relay did not bind a UDP port")
	}
	client.Device.Peers = []PeerConfig{{
		PublicKey:    hex.EncodeToString(relayKey.PublicKey().Bytes()),
		PreSharedKey: zeroWireGuardKey,
		Endpoint:     &endpoint,
	}}

	listener, err := tnet.ListenTCPAddrPort(mullvadAPI)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer()
	t.Cleanup(server.Stop)
	relay := &testMullvadRelay{dev: dev, parent: parent, registrations: make(chan string, 2), wrongPSK: wrongPSK}
	mullvad.RegisterEphemeralPeerServer(server, relay)
	go func() { _ = server.Serve(listener) }()
	return relay, client, tnet
}

func TestQuantumTunnelStartsAndReconnectsWithFreshKeys(t *testing.T) {
	relay, conf, relayNet := newTestMullvadRelay(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	logger := device.NewLogger(device.LogLevelSilent, "")
	tun, err := StartWireguardContext(ctx, conf, device.LogLevelSilent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Dev.Close)
	if tun.SystemDNS || len(conf.Device.DNS) != 0 {
		t.Fatal("post-quantum tunnel should default to Mullvad DNS without altering the configuration")
	}
	var initialKey string
	select {
	case initialKey = <-relay.registrations:
	case <-ctx.Done():
		t.Fatal("startup skipped registration")
	}
	clientPrefix := netip.PrefixFrom(conf.Device.Endpoint[0], 32)
	if err := relay.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=%s\n", initialKey, clientPrefix)); err != nil {
		t.Fatal(err)
	}
	service := netip.AddrPortFrom(mullvadAPI.Addr(), 8080)
	listener, err := relayNet.ListenTCPAddrPort(service)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	dataConn, err := tun.Tnet.DialContextTCPAddrPort(ctx, service)
	if err != nil {
		t.Fatalf("dial through upgraded tunnel: %v", err)
	}
	_ = dataConn.Close()

	// Simulate relay-side loss of the ephemeral registration.
	if err := relay.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\npublic_key=%s\nallowed_ip=%s\n", initialKey, relay.parent, clientPrefix)); err != nil {
		t.Fatal(err)
	}
	if _, err := reconnectQuantumTunnel(ctx, conf.Device, tun.Dev, logger); err != nil {
		t.Fatal(err)
	}
	var nextKey string
	select {
	case nextKey = <-relay.registrations:
	case <-ctx.Done():
		t.Fatal("reconnection skipped registration")
	}
	if nextKey == initialKey || conf.Device.Peers[0].PreSharedKey != zeroWireGuardKey {
		t.Fatal("reconnection reused an ephemeral key or mutated the parent configuration")
	}
	if err := relay.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=%s\n", nextKey, clientPrefix)); err != nil {
		t.Fatal(err)
	}
	dataConn, err = tun.Tnet.DialContextTCPAddrPort(ctx, service)
	if err != nil {
		t.Fatalf("dial through reconnected tunnel: %v", err)
	}
	_ = dataConn.Close()
}

func TestQuantumTunnelFailsClosedWhenHandshakeFails(t *testing.T) {
	relay, conf, _ := newTestMullvadRelay(t, true)
	tun, err := StartWireguardContext(t.Context(), conf, device.LogLevelSilent)
	if tun != nil {
		tun.Dev.Close()
		t.Fatal("startup exposed a data tunnel without a successful post-quantum handshake")
	}
	if err == nil || !strings.Contains(err.Error(), "wait for post-quantum WireGuard handshake") {
		t.Fatalf("expected the post-quantum handshake to fail, got %v", err)
	}
	if len(relay.registrations) != 1 {
		t.Fatal("the failure did not occur after a successful registration")
	}
}

func TestQuantumResistanceConfig(t *testing.T) {
	const confText = `[Interface]
PrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=
Address = %s
%s

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
%s`
	for _, tc := range []struct {
		name, setting, address, peer string
		want                         bool
		wantError                    string
	}{
		{"enabled by default", "", "10.64.1.2/32", "Endpoint = 127.0.0.1:51820", true, ""},
		{"explicitly enabled", "QuantumResistance = true", "10.64.1.2/32", "Endpoint = 127.0.0.1:51820", true, ""},
		{"disabled", "QuantumResistance = false", "fd00::2/128", "", false, ""},
		{"invalid flag", "QuantumResistance = yes-please", "10.64.1.2/32", "", false, "invalid QuantumResistance"},
		{"IPv6 only", "", "fd00::2/128", "Endpoint = 127.0.0.1:51820", false, "requires an IPv4 Address"},
		{"missing endpoint", "", "10.64.1.2/32", "", false, "requires exactly one Mullvad peer with an Endpoint"},
		{"multiple peers", "", "10.64.1.2/32", "Endpoint = 127.0.0.1:51820\n[Peer]\nPublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=", false, "requires exactly one Mullvad peer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "moleproxy.conf")
			if err := os.WriteFile(path, fmt.Appendf(nil, confText, tc.address, tc.setting, tc.peer), 0600); err != nil {
				t.Fatal(err)
			}
			conf, err := ParseConfig(path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected %q, got %v", tc.wantError, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if conf.Device.QuantumResistance != tc.want {
				t.Fatalf("QuantumResistance = %t, want %t", conf.Device.QuantumResistance, tc.want)
			}
		})
	}
}
