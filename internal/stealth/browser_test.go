package stealth

import (
	"slices"
	"testing"
)

func TestEnabled(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "on", "yes"} {
		t.Setenv("ARTEX_BROWSER_STEALTH", v)
		if !Enabled() {
			t.Errorf("%q not enabled", v)
		}
	}
	for _, v := range []string{"", "0", "false", "off", "no", "maybe"} {
		t.Setenv("ARTEX_BROWSER_STEALTH", v)
		if Enabled() {
			t.Errorf("%q enabled", v)
		}
	}
}

func TestStealthArgsAndUserAgent(t *testing.T) {
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "")
	t.Setenv("ARTEX_TARGET_USER_AGENTS", " | |ua-pool-a|ua-pool-b")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ua-single")
	if len(StealthArgs(false)) != 0 {
		t.Fatal("disabled stealth returned args")
	}
	args := StealthArgs(true)
	for _, want := range []string{
		"--disable-blink-features=AutomationControlled",
		"--lang=en-US",
		"--accept-lang=en-US,en;q=0.9",
		"--user-agent=ua-pool-a",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("args missing %q: %v", want, args)
		}
	}
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "bad\nua")
	t.Setenv("ARTEX_TARGET_USER_AGENTS", "")
	if got := BrowserUserAgent(); got != "ua-single" {
		t.Fatalf("fallback UA = %q, want ua-single", got)
	}
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "ua-explicit")
	if got := BrowserUserAgent(); got != "ua-explicit" {
		t.Fatalf("explicit UA = %q", got)
	}
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	if got := BrowserUserAgent(); got != "" {
		t.Fatalf("empty UA candidates returned %q", got)
	}
	if args := StealthArgs(true); slices.Contains(args, "--user-agent=") {
		t.Fatalf("empty UA emitted: %v", args)
	}
}
