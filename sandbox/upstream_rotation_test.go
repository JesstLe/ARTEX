package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestParseUpstreamProxies(t *testing.T) {
	got, err := ParseUpstreamProxies("http://203.0.113.10:3128|socks5://user:p%40ss@203.0.113.11:1080|http://203.0.113.10:3128")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://203.0.113.10:3128", "socks5://user:p%40ss@203.0.113.11:1080"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseUpstreamProxies = %q, want %q", got, want)
	}
	if _, err := ParseUpstreamProxy("tor://203.0.113.30"); err != nil {
		t.Fatalf("tor:// alias rejected: %v", err)
	}
	u, err := ParseUpstreamProxy("tor://203.0.113.30")
	if err != nil || u.Port() != "9050" {
		t.Fatalf("tor default port = %q %v, want 9050", u.Port(), err)
	}
	for _, bad := range []string{"", "|", "ftp://203.0.113.10:21", "http://203.0.113.10", "http://127.0.0.1:3128"} {
		if _, err := ParseUpstreamProxies(bad); err == nil {
			t.Errorf("ParseUpstreamProxies(%q) accepted", bad)
		}
	}
}

func TestUseUpstreamProxiesResolvesAllAndRotates(t *testing.T) {
	names := map[string][]netip.Addr{
		"proxy1.example": {netip.MustParseAddr("203.0.113.10")},
		"proxy2.example": {netip.MustParseAddr("2001:db8::11")},
	}
	pol, err := NewEgressPolicy("t", nil, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := names[host]; ok {
			return slices.Clone(a), nil
		}
		return nil, errors.New("no such host")
	}
	if err := pol.UseUpstreamProxies(context.Background(), "http://proxy1.example:3128|socks5://proxy2.example:1080"); err != nil {
		t.Fatal(err)
	}
	if pol.UpstreamProxyCount() != 2 || len(pol.upstreams) != 2 {
		t.Fatalf("proxies = %d %d, want 2", pol.UpstreamProxyCount(), len(pol.upstreams))
	}
	// Every proxy address joins the never-list.
	for _, ip := range []string{"203.0.113.10", "2001:db8::11"} {
		if !pol.inNever(netip.MustParseAddr(ip)) {
			t.Errorf("proxy address %s not in never-list", ip)
		}
	}
	// The pick is random per connection: both proxies are sampled.
	seen := map[string]bool{}
	for range 40 {
		seen[pol.pickUpstream().addr.String()] = true
	}
	if len(seen) != 2 {
		t.Fatalf("pickUpstream sampled %v, want both proxies", seen)
	}
	// A reloaded copy keeps the list.
	pol.Reload = func(context.Context) (*EgressPolicy, error) { return &EgressPolicy{}, nil }
	next, err := pol.current(context.Background())
	if err != nil || next.UpstreamProxyCount() != 2 {
		t.Fatalf("copied policy lost proxies: %d %v", next.UpstreamProxyCount(), err)
	}
}
