package mobile

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestLiveExitICMP is the integration gate for the gomobile shim: it dials a
// real kernel WireGuard server (deploy/exit) and expects an ICMP echo reply to
// come back through the tunnel. It is skipped unless the three env vars below
// are set, so CI and contributors without a server are unaffected.
//
//	UMBRA_EXIT_ENDPOINT   host:port of the exit's WireGuard listener
//	UMBRA_EXIT_CLIENT_KEY base64 private key already added as a peer server-side
//	UMBRA_EXIT_SERVER_PUB base64 public key from deploy/exit/config/server.pub
func TestLiveExitICMP(t *testing.T) {
	endpoint := os.Getenv("UMBRA_EXIT_ENDPOINT")
	priv := os.Getenv("UMBRA_EXIT_CLIENT_KEY")
	serverPub := os.Getenv("UMBRA_EXIT_SERVER_PUB")
	if endpoint == "" || priv == "" || serverPub == "" {
		t.Skip("set UMBRA_EXIT_ENDPOINT, UMBRA_EXIT_CLIENT_KEY and UMBRA_EXIT_SERVER_PUB to run")
	}

	sink := &chanSink{ch: make(chan []byte, 16)}
	cfg, _ := json.Marshal(Config{
		PrivateKey:          priv,
		PeerPublicKey:       serverPub,
		Endpoint:            endpoint,
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: 5,
		MTU:                 1280,
	})
	tun, err := Start(string(cfg), sink)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer tun.Stop()

	client := netip.MustParseAddr("10.66.66.99")
	server := netip.MustParseAddr("10.66.66.1")
	request := icmpEcho(client, server, 0x554d, 1)
	if err := tun.WritePacket(request); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The exit kernel answers echo requests to its own tunnel address, so a
	// decrypted type-0 ICMP packet proves both handshake and both directions.
	deadline := time.After(10 * time.Second)
	for {
		select {
		case got := <-sink.ch:
			if len(got) >= 28 && got[0]>>4 == 4 && got[9] == 1 && got[20] == 0 {
				t.Logf("ICMP reply: %d bytes, status %s", len(got), tun.StatusJSON())
				return
			}
		case <-deadline:
			t.Fatalf("no ICMP reply through the exit; status %s", tun.StatusJSON())
		}
	}
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// icmpEcho builds a complete IPv4 + ICMP echo request with valid checksums.
func icmpEcho(src, dst netip.Addr, id, seq uint16) []byte {
	const payload = "umbra-live-exit"
	icmp := make([]byte, 8+len(payload))
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))

	ip := make([]byte, 20+len(icmp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], id)
	ip[8] = 64
	ip[9] = 1 // ICMP
	copy(ip[12:16], src.AsSlice())
	copy(ip[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:20]))
	copy(ip[20:], icmp)
	return ip
}
