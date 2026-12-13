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

func (s *chanSink) Deliver(p []byte) bool {
	select {
	case s.ch <- append([]byte(nil), p...):
		return true
	default:
		return false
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

// TestConcurrentWritesAndStop races the packet path against Stop. Before the
// RWMutex this dereferenced a nil tun and panicked.
func TestConcurrentWritesAndStop(t *testing.T) {
	priv, pub := keypair(t)
	cfg, _ := json.Marshal(Config{
		PrivateKey:    priv,
		PeerPublicKey: pub,
		AllowedIPs:    []string{"0.0.0.0/0"},
		MTU:           1280,
	})
	tun, err := Start(string(cfg), &chanSink{ch: make(chan []byte, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Stop()

	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			pkt := ipv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, "x")
			for j := 0; j < 500; j++ {
				_ = tun.WritePacket(pkt)
				_ = tun.StatusJSON()
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	tun.Stop()
	for i := 0; i < 4; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("writer did not finish after Stop")
		}
	}
}

// TestReadDrainsAfterClose checks that packets queued before Close are still
// returned before the closed error, rather than being lost to a random select.
func TestReadDrainsAfterClose(t *testing.T) {
	tun := newPacketTun(1280, &chanSink{ch: make(chan []byte, 1)})
	if err := tun.inject([]byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	_ = tun.Close()

	buf := make([][]byte, 1)
	buf[0] = make([]byte, 64)
	sizes := make([]int, 1)
	n, err := tun.Read(buf, sizes, 0)
	if err != nil || n != 1 || sizes[0] != 4 {
		t.Fatalf("queued packet lost on close: n=%d size=%d err=%v", n, sizes[0], err)
	}
	if _, err := tun.Read(buf, sizes, 0); err == nil {
		t.Fatal("expected closed error after the queue drained")
	}
}

// TestInjectDropsOldest checks the full-queue policy: the newest packet is the
// one kept.
func TestInjectDropsOldest(t *testing.T) {
	tun := newPacketTun(1280, &chanSink{ch: make(chan []byte, 1)})
	pkt := func(b byte) []byte { return []byte{0x45, b} }
	for i := 0; i < 300; i++ {
		_ = tun.inject(pkt(byte(i)))
	}
	if tun.droppedCount() == 0 {
		t.Fatal("expected drops to be counted")
	}
	_ = tun.Close() // so the drain below terminates
	buf := make([][]byte, 1)
	buf[0] = make([]byte, 64)
	sizes := make([]int, 1)
	last := byte(0)
	for {
		n, err := tun.Read(buf, sizes, 0)
		if err != nil || n != 1 {
			break
		}
		last = buf[0][1]
	}
	if last != 43 { // byte(299), the final injected packet
		t.Fatalf("newest packet was not kept: tail is %d", last)
	}
}
