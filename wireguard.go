package wireproxy

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"net/netip"

	"github.com/MakeNowJust/heredoc/v2"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// DeviceSetting contains the parameters for setting up a tun interface
type DeviceSetting struct {
	IpcRequest string
	DNS        []netip.Addr
	DeviceAddr []netip.Addr
	MTU        int
}

// CreateIPCRequest serialize the config into an IPC request and DeviceSetting
func CreateIPCRequest(conf *DeviceConfig) (*DeviceSetting, error) {
	var request bytes.Buffer

	fmt.Fprintf(&request, "private_key=%s\n", conf.SecretKey)

	if conf.ListenPort != nil {
		fmt.Fprintf(&request, "listen_port=%d\n", *conf.ListenPort)
	}

	for _, peer := range conf.Peers {
		fmt.Fprintf(&request, heredoc.Doc(`
				public_key=%s
				persistent_keepalive_interval=%d
				preshared_key=%s
			`),
			peer.PublicKey, peer.KeepAlive, peer.PreSharedKey,
		)
		if peer.Endpoint != nil {
			fmt.Fprintf(&request, "endpoint=%s\n", *peer.Endpoint)
		}

		if len(peer.AllowedIPs) > 0 {
			for _, ip := range peer.AllowedIPs {
				fmt.Fprintf(&request, "allowed_ip=%s\n", ip.String())
			}
		} else {
			request.WriteString(heredoc.Doc(`
				allowed_ip=0.0.0.0/0
				allowed_ip=::0/0
			`))
		}
	}

	setting := &DeviceSetting{IpcRequest: request.String(), DNS: conf.DNS, DeviceAddr: conf.Endpoint, MTU: conf.MTU}
	return setting, nil
}

// StartWireguard creates a tun interface on netstack given a configuration
func StartWireguard(conf *Configuration, logLevel int) (*VirtualTun, error) {
	return StartWireguardContext(context.Background(), conf, logLevel)
}

// StartWireguardContext starts a tunnel and uses ctx to cancel post-quantum negotiation and recovery.
func StartWireguardContext(ctx context.Context, conf *Configuration, logLevel int) (*VirtualTun, error) {
	deviceConf := conf.Device
	if err := validateQuantumResistance(deviceConf); err != nil {
		return nil, err
	}
	logger := device.NewLogger(logLevel, "")
	activeConf := deviceConf
	if deviceConf.QuantumResistance {
		var err error
		activeConf, err = negotiateQuantumTunnel(ctx, deviceConf, logger)
		if err != nil {
			return nil, err
		}
	}

	setting, err := CreateIPCRequest(activeConf)
	if err != nil {
		return nil, err
	}
	dev, tnet, err := startWireguardDevice(setting, logger)
	if err != nil {
		return nil, err
	}
	if deviceConf.QuantumResistance {
		handshake, err := waitForQuantumHandshake(ctx, dev, deviceConf.Peers[0].PublicKey)
		if err != nil {
			dev.Close()
			return nil, err
		}
		go maintainQuantumTunnel(ctx, deviceConf, dev, logger, handshake)
	}

	hasV4 := false
	hasV6 := false
	for _, addr := range setting.DeviceAddr {
		if addr.Is4() {
			hasV4 = true
		}
		if addr.Is6() {
			hasV6 = true
		}
	}

	if conf.Resolve.ResolveStrategy == "auto" {
		if hasV4 && !hasV6 {
			conf.Resolve.ResolveStrategy = "ipv4"
		} else {
			conf.Resolve.ResolveStrategy = "ipv6"
		}
	}
	return &VirtualTun{
		Tnet:           tnet,
		Dev:            dev,
		Conf:           deviceConf,
		ResolveConfig:  conf.Resolve,
		SystemDNS:      len(setting.DNS) == 0,
		PingRecord:     make(map[string]uint64),
		PingRecordLock: new(sync.Mutex),
	}, nil
}

func startWireguardDevice(setting *DeviceSetting, logger *device.Logger) (*device.Device, *netstack.Net, error) {
	tun, tnet, err := netstack.CreateNetTUN(setting.DeviceAddr, setting.DNS, setting.MTU)
	if err != nil {
		return nil, nil, err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(setting.IpcRequest); err != nil {
		dev.Close()
		return nil, nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, err
	}
	return dev, tnet, nil
}
