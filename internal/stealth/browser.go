// Package stealth holds the small shared helpers for the opt-in browser
// anti-automation baseline (ARTEX_BROWSER_STEALTH). Both the shared Chromium
// launcher (server) and the private Playwright MCP config writers (server,
// sandbox runner) use the same args, so the two browser paths cannot drift.
package stealth

import (
	"os"
	"strings"
)

// Enabled reports whether ARTEX_BROWSER_STEALTH asks for the opt-in browser
// anti-automation baseline. Unset, "0", "false", "off", "no" and any other
// value are off (default).
func Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_BROWSER_STEALTH"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// BrowserUserAgent returns the opt-in User-Agent for the stealth browser:
// ARTEX_BROWSER_USER_AGENT, else the first valid ARTEX_TARGET_USER_AGENTS member
// ('|'-separated), else ARTEX_TARGET_USER_AGENT. Invalid values (control
// characters, empty, longer than 512 bytes) are skipped.
func BrowserUserAgent() string {
	candidates := []string{os.Getenv("ARTEX_BROWSER_USER_AGENT")}
	if pool := os.Getenv("ARTEX_TARGET_USER_AGENTS"); strings.TrimSpace(pool) != "" {
		candidates = append(candidates, strings.Split(pool, "|")...)
	}
	candidates = append(candidates, os.Getenv("ARTEX_TARGET_USER_AGENT"))
	for _, c := range candidates {
		ua := strings.TrimSpace(c)
		if ua == "" || len(ua) > 512 || strings.ContainsFunc(ua, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			continue
		}
		return ua
	}
	return ""
}

// StealthArgs returns the opt-in Chromium launch args when enabled is true:
// AutomationControlled disabled, en-US language headers and, when a valid UA is
// configured, --user-agent=<UA>. Enabled == false returns nil so default launch
// arguments are byte-for-byte unchanged.
func StealthArgs(enabled bool) []string {
	if !enabled {
		return nil
	}
	args := []string{
		"--disable-blink-features=AutomationControlled",
		"--lang=en-US",
		"--accept-lang=en-US,en;q=0.9",
	}
	if ua := BrowserUserAgent(); ua != "" {
		args = append(args, "--user-agent="+ua)
	}
	return args
}

// BrowserArgs is StealthArgs(Enabled()).
func BrowserArgs() []string { return StealthArgs(Enabled()) }
