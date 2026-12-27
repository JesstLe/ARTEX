package traffic

import (
	"slices"
	"strconv"
	"testing"
)

func TestValidateProxyList(t *testing.T) {
	got, err := ValidateProxyList(" http://203.0.113.10:3128 | socks5://user:pass@203.0.113.11:1080 | http://203.0.113.10:3128 ")
	if err != nil {
		t.Fatal(err)
	}
	var gotStr []string
	for _, u := range got {
		gotStr = append(gotStr, u.String())
	}
	want := []string{"http://203.0.113.10:3128", "socks5://user:pass@203.0.113.11:1080"}
	if !slices.Equal(gotStr, want) {
		t.Fatalf("list = %v, want %v", gotStr, want)
	}
	if _, err := ValidateProxyList("|"); err == nil {
		t.Error("empty list accepted")
	}
	if _, err := ValidateProxyList("http://203.0.113.10:3128|nope://x"); err == nil {
		t.Error("invalid list member accepted")
	}
	// More than 16 unique entries are capped.
	var many string
	for i := range 20 {
		if i > 0 {
			many += "|"
		}
		many += "http://203.0.113.10:" + strconv.Itoa(3128+i)
	}
	got, err = ValidateProxyList(many)
	if err != nil || len(got) != 16 {
		t.Fatalf("cap: len=%d err=%v, want 16", len(got), err)
	}
}

func TestSetUpstreamProxyListRotates(t *testing.T) {
	tr := &Traffic{}
	raw := "http://203.0.113.10:3128|socks5://203.0.113.11:1080"
	if err := tr.SetUpstreamProxy(raw); err != nil {
		t.Fatal(err)
	}
	first := tr.upstream.Load()
	if first == nil || first.String() != "http://203.0.113.10:3128" {
		t.Fatalf("first upstream = %v", first)
	}
	seen := map[string]bool{}
	for range 4 {
		u := tr.pickUpstream()
		if u == nil {
			t.Fatal("nil upstream")
		}
		seen[u.String()] = true
	}
	if len(seen) != 2 {
		t.Fatalf("rotation sampled %v, want both proxies", seen)
	}
	if tr.UsesUpstreamProxy("http://203.0.113.10:3128|https://203.0.113.11:443") {
		// socks5 default port is 1080, not https; this should not match.
		t.Fatal("unrelated list matched")
	}
	if !tr.UsesUpstreamProxy("http://203.0.113.10:3128 | socks5://203.0.113.11:1080") {
		t.Fatal("normalized list did not match")
	}
	if tr.UsesUpstreamProxy("http://203.0.113.10:3128") {
		t.Fatal("single proxy matched a list setting")
	}
	// An invalid list does not mutate the current state.
	if err := tr.SetUpstreamProxy("http://203.0.113.10:3128|nope://x"); err == nil {
		t.Fatal("invalid list accepted")
	}
	if !tr.UsesUpstreamProxy(raw) {
		t.Fatal("invalid set mutated upstream")
	}
	// Clearing drops everything.
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if tr.upstream.Load() != nil || tr.upstreams.Load() != nil || !tr.UsesUpstreamProxy("") {
		t.Fatal("clear left an upstream")
	}
	if got := PickProxyURL(raw); got != "http://203.0.113.10:3128" && got != "socks5://203.0.113.11:1080" {
		t.Fatalf("PickProxyURL = %q", got)
	}
}
