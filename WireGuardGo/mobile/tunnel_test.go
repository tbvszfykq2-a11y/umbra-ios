package mobile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

type chanSink struct{ ch chan []byte }

func (s *chanSink) Deliver(p []byte) {
	select {
	case s.ch <- append([]byte(nil), p...):
	default:
	}
}

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	var p [32]byte
	if _, err := rand.Read(p[:]); err != nil {
		t.Fatal(err)
	}
	pubBytes, err := curve25519.X25519(p[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(p[:]), base64.StdEncoding.EncodeToString(pubBytes)
}

// An IPv4 header plus an 8-byte payload, with the given source/destination.
func ipv4Packet(src, dst [4]byte, payload string) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	pkt[2] = byte(len(pkt) >> 8)
	pkt[3] = byte(len(pkt))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	copy(pkt[20:], payload)
	return pkt
}

func status(t *testing.T, tun *Tunnel) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(tun.StatusJSON()), &m); err != nil {
		t.Fatalf("status: %v", err)
	}
	return m
}

// TestTwoDevicesExchangePackets drives a real WireGuard handshake and data
// path over loopback: two devices, two fake tuns, two UDP binds. This is the
// same code path the extension uses, minus the iOS packet flow.
func TestTwoDevicesExchangePackets(t *testing.T) {
	privA, pubA := keypair(t)
	privB, pubB := keypair(t)

	sinkA := &chanSink{ch: make(chan []byte, 8)}
	sinkB := &chanSink{ch: make(chan []byte, 8)}

	cfgB, _ := json.Marshal(Config{
		PrivateKey:    privB,
		PeerPublicKey: pubA,
		AllowedIPs:    []string{"10.0.0.1/32"},
		MTU:           1280,
	})
	b, err := Start(string(cfgB), sinkB)
	if err != nil {
		t.Fatalf("start B: %v", err)
	}
	defer b.Stop()

	portB := b.bind.conn.LocalAddr().(*net.UDPAddr).Port
	cfgA, _ := json.Marshal(Config{
		PrivateKey:          privA,
		PeerPublicKey:       pubB,
		Endpoint:            "127.0.0.1:" + strconv.Itoa(portB),
		AllowedIPs:          []string{"10.0.0.2/32"},
		PersistentKeepalive: 1,
		MTU:                 1280,
	})
	a, err := Start(string(cfgA), sinkA)
	if err != nil {
		t.Fatalf("start A: %v", err)
	}
	defer a.Stop()

	if err := a.WritePacket(ipv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, "umbra-exit")); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case got := <-sinkB.ch:
		if len(got) != 30 || string(got[20:]) != "umbra-exit" {
			t.Fatalf("unexpected packet: %d bytes %q", len(got), got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not traverse the WireGuard tunnel")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := status(t, a)
		if age, ok := st["handshakeAge"].(float64); ok && age >= 0 {
			if rx, _ := st["rxBytes"].(float64); rx == 0 {
				t.Logf("status before reply: %v", st)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no handshake reported: %s", a.StatusJSON())
}

func TestRejectsShortKey(t *testing.T) {
	cfg, _ := json.Marshal(Config{
		PrivateKey:    base64.StdEncoding.EncodeToString([]byte("short")),
		PeerPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		AllowedIPs:    []string{"0.0.0.0/0"},
	})
	if _, err := Start(string(cfg), &chanSink{ch: make(chan []byte, 1)}); err == nil {
		t.Fatal("expected a short-key error")
	}
}

func TestRejectsBadMTU(t *testing.T) {
	priv, pub := keypair(t)
	cfg, _ := json.Marshal(Config{
		PrivateKey:    priv,
		PeerPublicKey: pub,
		MTU:           9000,
	})
	if _, err := Start(string(cfg), &chanSink{ch: make(chan []byte, 1)}); err == nil {
		t.Fatal("expected an MTU error")
	}
}
