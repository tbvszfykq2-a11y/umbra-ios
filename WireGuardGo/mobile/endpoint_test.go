package mobile

import (
	"net/netip"
	"testing"
)

func TestParseEndpointLiteral(t *testing.T) {
	b := &udpBind{}
	ep, err := b.ParseEndpoint("1.2.3.4:51820")
	if err != nil {
		t.Fatalf("literal: %v", err)
	}
	if got := ep.DstToString(); got != "1.2.3.4:51820" {
		t.Fatalf("literal round trip: %q", got)
	}
	if _, err := b.ParseEndpoint("[2001:db8::1]:51820"); err != nil {
		t.Fatalf("v6 literal: %v", err)
	}
}

func TestParseEndpointHostname(t *testing.T) {
	b := &udpBind{}
	ep, err := b.ParseEndpoint("localhost:51820")
	if err != nil {
		t.Fatalf("hostname: %v", err)
	}
	addr, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil || addr.Port() != 51820 {
		t.Fatalf("hostname resolved badly: %q", ep.DstToString())
	}
	if !addr.Addr().IsLoopback() {
		t.Fatalf("localhost resolved to %s", addr.Addr())
	}
}

func TestParseEndpointRejectsGarbage(t *testing.T) {
	b := &udpBind{}
	for _, s := range []string{"", "nonsense", "1.2.3.4", "1.2.3.4:0"} {
		if _, err := b.ParseEndpoint(s); err == nil {
			t.Fatalf("%q should fail", s)
		}
	}
}
