// Command umbra-doh is the exit's DNS path: UDP DNS in on the WireGuard
// address, DoH out to a pinned resolver over HTTP/2.
//
// It exists because Python's stdlib HTTP client only speaks HTTP/1.1, and the
// resolver rejects that with 505. Go's net/http negotiates HTTP/2 by default.
// No query logging.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

const maxMessage = 4096

func main() {
	bind := flag.String("bind", "", "address to bind (required, never a wildcard)")
	port := flag.Int("port", 53, "UDP port")
	resolver := flag.String("url", "https://dns.quad9.net/dns-query", "DoH endpoint")
	flag.Parse()

	ip := net.ParseIP(*bind)
	if ip == nil || ip.IsUnspecified() {
		fmt.Fprintln(os.Stderr, "refusing to bind DNS to a wildcard or invalid address")
		os.Exit(2)
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "port out of range")
		os.Exit(2)
	}
	if u, err := url.Parse(*resolver); err != nil || u.Scheme != "https" {
		fmt.Fprintln(os.Stderr, "resolver must be an https URL")
		os.Exit(2)
	}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: *port})
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer conn.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	log.Printf("umbra-exit: DoH forwarder on %s:%d -> %s", *bind, *port, *resolver)

	for {
		buf := make([]byte, maxMessage)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			log.Printf("read: %v", err)
			return
		}
		query := append([]byte(nil), buf[:n]...)
		go forward(conn, client, *resolver, query, addr)
	}
}

func forward(conn *net.UDPConn, client *http.Client, resolver string, query []byte, addr *net.UDPAddr) {
	response, err := exchange(client, resolver, query)
	if err != nil {
		response = servfail(query)
	}
	if len(response) >= 12 && len(query) >= 2 {
		if _, err := conn.WriteToUDP(response, addr); err != nil {
			log.Printf("write: %v", err)
		}
	}
}

func exchange(client *http.Client, resolver string, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > maxMessage {
		return nil, fmt.Errorf("bad query length")
	}
	req, err := http.NewRequest(http.MethodPost, resolver, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("short response")
	}
	if !bytes.Equal(body[:2], query[:2]) {
		return nil, fmt.Errorf("response id mismatch")
	}
	return body, nil
}

// servfail preserves the query id and sets QR|RD|RA with RCODE=2.
func servfail(query []byte) []byte {
	out := make([]byte, 12)
	if len(query) >= 2 {
		copy(out[:2], query[:2])
	}
	out[2] = 0x81
	out[3] = 0x82
	return out
}
