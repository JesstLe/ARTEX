package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSharedBrowserStealthArgs(t *testing.T) {
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	t.Setenv("ARTEX_TARGET_USER_AGENTS", "")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")

	plain := sharedBrowserArgs("/tmp/profile", "", "", "linux", false)
	for _, a := range plain {
		if strings.HasPrefix(a, "--") && (slices.Contains([]string{"--disable-blink-features=AutomationControlled", "--lang=en-US", "--accept-lang=en-US,en;q=0.9"}, a) || strings.HasPrefix(a, "--user-agent")) {
			t.Fatalf("default args unexpectedly carry stealth flag %q: %v", a, plain)
		}
	}

	stealth := sharedBrowserArgs("/tmp/profile", "", "", "linux", false, true)
	has := func(want string) bool { return slices.Contains(stealth, want) }
	for _, want := range []string{
		"--disable-blink-features=AutomationControlled",
		"--lang=en-US",
		"--accept-lang=en-US,en;q=0.9",
		"--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
	} {
		if !has(want) {
			t.Errorf("stealth args missing %q: %v", want, stealth)
		}
	}
}

func TestBrowserStealthUserAgentFallbacks(t *testing.T) {
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "")
	t.Setenv("ARTEX_TARGET_USER_AGENTS", " |ua-first|ua-second")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ua-single")
	if got := browserStealthUserAgent(); got != "ua-first" {
		t.Fatalf("UA pool fallback = %q, want ua-first", got)
	}
	t.Setenv("ARTEX_TARGET_USER_AGENTS", "")
	if got := browserStealthUserAgent(); got != "ua-single" {
		t.Fatalf("single UA fallback = %q, want ua-single", got)
	}
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "bad\nvalue")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	if got := browserStealthUserAgent(); got != "" {
		t.Fatalf("invalid UA accepted: %q", got)
	}
}

func TestPrivateBrowserConfigGetsStealthArgs(t *testing.T) {
	t.Setenv("ARTEX_BROWSER_STEALTH", "true")
	t.Setenv("ARTEX_BROWSER_USER_AGENT", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	row := &db.MCPServer{Name: "browser", Transport: "stdio", Command: "playwright-mcp",
		Args: encodeJSON([]string{"--headless", "--browser", "chromium"}), Env: encodeJSON(map[string]string{})}
	cfgRow, cleanup, err := browserMCPRowWithCaptureCAPin(row)
	if err != nil || cleanup == nil || cfgRow == row {
		t.Fatalf("stealth config not prepared: rowSame=%v cleanup=%v err=%v", cfgRow == row, cleanup == nil, err)
	}
	defer cleanup()
	path := decodeStrMap(cfgRow.Env)["PLAYWRIGHT_MCP_CONFIG"]
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--disable-blink-features=AutomationControlled", "--lang=en-US", "--accept-lang=en-US,en;q=0.9", "--user-agent=Mozilla/5.0"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("private browser config missing %q: %s", want, raw)
		}
	}
}
