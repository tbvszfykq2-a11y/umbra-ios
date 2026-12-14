// Package mobile is the gomobile surface for Umbra's WireGuard exit.
//
// It is deliberately small: the Swift side owns policy, modes and the kill
// switch; this package owns only the Noise transport. The tun device is fake —
// packets arrive from the packet tunnel's read loop and decrypted packets are
// handed back through PacketSink — and the bind is a plain UDP socket.
package mobile

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// PacketSink receives decrypted IP packets for writePackets. It returns false
// when the host could not take the packet, so the fake TUN can count the drop
// instead of pretending delivery succeeded.
type PacketSink interface {
	Deliver(packet []byte) bool
}

// Config is the JSON contract with Swift. PrivateKey is present only in the
// start call; it is never logged or returned.
type Config struct {
	PrivateKey          string   `json:"privateKey"`
	PeerPublicKey       string   `json:"peerPublicKey"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowedIPs"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
	MTU                 int      `json:"mtu"`
}

// Tunnel is one live WireGuard device.
//
// mu guards the three fields: Stop may run on a different thread from the
// packet path, and `WritePacket` must not dereference a tunnel that has been
// closed underneath it. The device call itself runs under the read lock so
// wireguard-go does not see a concurrent Close.
type Tunnel struct {
	mu   sync.RWMutex
	dev  *device.Device
	tun  *packetTun
	bind *udpBind
}

// Start parses cfgJSON, opens the UDP bind, and brings the device up.
func Start(cfgJSON string, sink PacketSink) (*Tunnel, error) {
	if sink == nil {
		return nil, errors.New("nil packet sink")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if cfg.MTU < 1280 || cfg.MTU > 1420 {
		return nil, fmt.Errorf("mtu %d out of range", cfg.MTU)
	}
	if len(cfg.AllowedIPs) == 0 {
		cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}

	t := newPacketTun(cfg.MTU, sink)
	b := &udpBind{}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("udp bind: %w", err)
	}
	_ = fns

	logger := &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(format string, args ...any) {

		fmt.Printf("umbra-wg: "+format+"\n", args...)
	}}
	dev := device.NewDevice(t, b, logger)

	uapi, err := uapiConfig(cfg)
	if err != nil {
		_ = t.Close()
		_ = b.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		_ = b.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = b.Close()
		return nil, fmt.Errorf("up: %w", err)
	}
	return &Tunnel{dev: dev, tun: t, bind: b}, nil
}

func uapiConfig(cfg Config) (string, error) {
	priv, err := decodeKey(cfg.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	pub, err := decodeKey(cfg.PeerPublicKey)
	if err != nil {
		return "", fmt.Errorf("peer key: %w", err)
	}
	var sb strings.Builder
	// UAPI uses lowercase hex; profiles carry base64.
	sb.WriteString("private_key=" + hex.EncodeToString(priv) + "\n")
	sb.WriteString("public_key=" + hex.EncodeToString(pub) + "\n")
	// A peer may have no endpoint yet: the server side learns it from the
	// first valid handshake.
	if cfg.Endpoint != "" {
		sb.WriteString("endpoint=" + cfg.Endpoint + "\n")
	}
	for _, ip := range cfg.AllowedIPs {
		if _, err := netip.ParsePrefix(ip); err != nil {
			return "", fmt.Errorf("allowed ip %q: %w", ip, err)
		}
		sb.WriteString("allowed_ip=" + ip + "\n")
	}
	if cfg.PersistentKeepalive > 0 {
		sb.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", cfg.PersistentKeepalive))
	}
	return sb.String(), nil
}

func decodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("key is %d bytes, want 32", len(b))
	}
	return b, nil
}

// WritePacket encrypts one IP packet. It must not be called after Stop.
func (t *Tunnel) WritePacket(packet []byte) error {
	if t == nil {
		return errors.New("tunnel is stopped")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.tun == nil {
		return errors.New("tunnel is stopped")
	}
	return t.tun.inject(packet)
}

// Stop tears the device down and closes the socket. It is idempotent and safe
// to race with WritePacket: the write lock waits for in-flight writes.
func (t *Tunnel) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	dev, pt, b := t.dev, t.tun, t.bind
	t.dev, t.tun, t.bind = nil, nil, nil
	t.mu.Unlock()

	if dev != nil {
		dev.Close()
	}
	if pt != nil {
		pt.Close()
	}
	if b != nil {
		b.Close()
	}
}

// StatusJSON reports handshake age and counters for the 15s health probe.
func (t *Tunnel) StatusJSON() string {
	if t == nil {
		return `{"up":false}`
	}
	t.mu.RLock()
	dev := t.dev
	t.mu.RUnlock()
	if dev == nil {
		return `{"up":false}`
	}
	raw, err := dev.IpcGet()
	if err != nil {
		return `{"up":false}`
	}
	var handshake int64
	var rx, tx uint64
	for _, line := range strings.Split(raw, "\n") {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "last_handshake_time_sec":
			fmt.Sscanf(kv[1], "%d", &handshake)
		case "rx_bytes":
			fmt.Sscanf(kv[1], "%d", &rx)
		case "tx_bytes":
			fmt.Sscanf(kv[1], "%d", &tx)
		}
	}
	age := int64(-1)
	if handshake > 0 {
		age = time.Now().Unix() - handshake
		if age < 0 {
			age = 0
		}
	}
	out, _ := json.Marshal(map[string]any{
		"up":           true,
		"handshakeAge": age,
		"rxBytes":      rx,
		"txBytes":      tx,
	})
	return string(out)
}

// MARK: - fake TUN

type packetTun struct {
	mtu      int
	in       chan []byte
	events   chan tun.Event
	closed   chan struct{}
	closeOne sync.Once
	sink     PacketSink
	dropped  atomic.Uint64
}

func newPacketTun(mtu int, sink PacketSink) *packetTun {
	t := &packetTun{
		mtu:    mtu,
		in:     make(chan []byte, 256),
		events: make(chan tun.Event, 4),
		closed: make(chan struct{}),
		sink:   sink,
	}
	t.events <- tun.EventUp
	return t
}

func (t *packetTun) inject(packet []byte) error {
	if len(packet) == 0 {
		return errors.New("empty packet")
	}
	if len(packet) > t.mtu+80 {
		return fmt.Errorf("packet of %d bytes exceeds mtu %d", len(packet), t.mtu)
	}
	select {
	case <-t.closed:
		return net.ErrClosed
	default:
	}

	select {
	case t.in <- packet:
		return nil
	default:
	}
	// Full: drop the oldest queued packet, not the newest. The newest is the
	// one the handshake or the retransmit is waiting on.
	t.dropped.Add(1)
	select {
	case <-t.in:
	default:
	}
	select {
	case t.in <- packet:
		return nil
	default:
		return errors.New("tun queue full")
	}
}

func (t *packetTun) File() *os.File { return nil }

func (t *packetTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// Drain before looking at the closed flag: Close does not drain `in`, and
	// choosing between two ready cases at random would lose queued packets.
	select {
	case packet := <-t.in:
		n := copy(bufs[0][offset:], packet)
		sizes[0] = n
		return 1, nil
	default:
	}
	select {
	case packet := <-t.in:
		n := copy(bufs[0][offset:], packet)
		sizes[0] = n
		return 1, nil
	case <-t.closed:
		return 0, net.ErrClosed
	}
}

// Write hands each decrypted packet to the host. The host is non-blocking, so
// this stays on wireguard-go's single event goroutine; a false result is a
// drop and is counted rather than reported as delivery.
func (t *packetTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		packet := append([]byte(nil), buf[offset:]...)
		if !t.sink.Deliver(packet) {
			t.dropped.Add(1)
		}
	}
	return len(bufs), nil
}

func (t *packetTun) MTU() (int, error)        { return t.mtu, nil }
func (t *packetTun) Name() (string, error)    { return "umbra0", nil }
func (t *packetTun) Events() <-chan tun.Event { return t.events }
func (t *packetTun) BatchSize() int           { return 1 }

func (t *packetTun) droppedCount() uint64 { return t.dropped.Load() }

func (t *packetTun) Close() error {
	t.closeOne.Do(func() {
		close(t.closed)
		// Buffered (4) and sent exactly once; non-blocking so Close can never
		// deadlock if nobody is reading events.
		select {
		case t.events <- tun.EventDown:
		default:
		}
		close(t.events)
	})
	return nil
}

// abort closes a tunnel that never became a device (device.NewDevice starts
// readers synchronously, so its channels must be closed or they leak).
func (t *packetTun) abort() { _ = t.Close() }

// MARK: - UDP bind

type udpBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

type udpEndpoint struct {
	addr netip.AddrPort
}

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.addr.String() }
func (e *udpEndpoint) DstToBytes() []byte {
	b, _ := e.addr.MarshalBinary()
	return b
}
func (e *udpEndpoint) DstIP() netip.Addr { return e.addr.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

func (b *udpBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.conn = c
	actual := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	return []conn.ReceiveFunc{b.receive}, actual, nil
}

func (b *udpBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return 0, net.ErrClosed
	}
	n, addr, err := c.ReadFromUDPAddrPort(packets[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	eps[0] = &udpEndpoint{addr: addr}
	return 1, nil
}

func (b *udpBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	dst, ok := ep.(*udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, dst.addr); err != nil {
			return err
		}
	}
	return nil
}

func (b *udpBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

func (b *udpBind) SetMark(uint32) error { return nil }
func (b *udpBind) BatchSize() int       { return 1 }

func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if addr, err := netip.ParseAddrPort(s); err == nil && addr.Port() != 0 {
		return &udpEndpoint{addr: addr}, nil
	}
	// Profiles may name the exit instead of pinning an IP. The UAPI accepts
	// hostnames, so resolve here rather than rejecting the profile.
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	resolved, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	addr, ok := netip.AddrFromSlice(resolved.IP)
	if !ok || resolved.Port < 1 || resolved.Port > 65535 {
		return nil, fmt.Errorf("unusable endpoint %q", s)
	}
	return &udpEndpoint{addr: netip.AddrPortFrom(addr.Unmap(), uint16(resolved.Port))}, nil
}
