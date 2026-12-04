package mullvad

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mceliece/mceliece460896"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const APIAddress = "10.64.0.1:1337"

const registrationTimeout = 30 * time.Second

// RegisterPeer registers ephemeral as a child of parent using a dialer on the parent tunnel.
func RegisterPeer(ctx context.Context, dial func(context.Context) (net.Conn, error), parent, ephemeral []byte) ([32]byte, error) {
	var psk [32]byte
	kems := [...]struct {
		name   string
		scheme kem.Scheme
	}{
		{"Classic-McEliece-460896f-round3", mceliece460896.Scheme()},
		{"ML-KEM-1024", mlkem1024.Scheme()},
	}
	privateKeys := make([]kem.PrivateKey, len(kems))
	req := &EphemeralPeerRequestV1{
		WgParentPubkey:        parent,
		WgEphemeralPeerPubkey: ephemeral,
		PostQuantum:           &PostQuantumRequestV1{},
	}
	for i, algorithm := range kems {
		if err := ctx.Err(); err != nil {
			return psk, err
		}
		public, private, err := algorithm.scheme.GenerateKeyPair()
		if err != nil {
			return psk, fmt.Errorf("generate %s key pair: %w", algorithm.name, err)
		}
		keyData, err := public.MarshalBinary()
		if err != nil {
			return psk, fmt.Errorf("encode %s public key: %w", algorithm.name, err)
		}
		privateKeys[i] = private
		req.PostQuantum.KemPubkeys = append(req.PostQuantum.KemPubkeys, &KemPubkeyV1{
			AlgorithmName: algorithm.name,
			KeyData:       keyData,
		})
	}

	// Give the RPC its full deadline after the CPU-intensive McEliece key generation.
	ctx, cancel := context.WithTimeout(ctx, registrationTimeout)
	defer cancel()

	// This cleartext HTTP/2 connection is authenticated and encrypted by the parent WireGuard tunnel.
	client, err := grpc.NewClient("passthrough:///"+APIAddress,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx) }),
		grpc.WithNoProxy(),
		grpc.WithDisableRetry(),
	)
	if err != nil {
		return psk, err
	}
	defer func() { _ = client.Close() }()

	resp, err := NewEphemeralPeerClient(client).RegisterPeerV1(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		return psk, err
	}
	ciphertexts := resp.GetPostQuantum().GetCiphertexts()
	if len(ciphertexts) != len(kems) {
		return psk, errors.New("incomplete post-quantum response from Mullvad")
	}

	// Mullvad returns the ciphertexts in the same order as the request and XORs the two shared secrets.
	for i, algorithm := range kems {
		secret, err := algorithm.scheme.Decapsulate(privateKeys[i], ciphertexts[i])
		if err != nil {
			return [32]byte{}, fmt.Errorf("decapsulate %s: %w", algorithm.name, err)
		}
		for j := range psk {
			psk[j] ^= secret[j]
		}
		clear(secret)
	}
	if psk == [32]byte{} {
		return psk, errors.New("negotiated a zero preshared key with Mullvad")
	}
	return psk, nil
}
