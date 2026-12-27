package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/internal/stealth"
	"github.com/Autumn-27/artex/internal/tlsfp"
	"github.com/Autumn-27/artex/traffic"
)

// stealthStatus reports the effective stealth-layer configuration of this panel
// process: noise profile, configured UA pool size, default header names (names
// only, never values), TLS fingerprint profile, browser stealth flag and the
// number of global proxy entries. Read-only; no secrets or addresses are returned.
func (s *Server) stealthStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	p := egress.CurrentProfile()
	names := make([]string, 0, len(p.Headers))
	for name := range p.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	tlsProf, tlsOn := tlsfp.Current()
	proxyEntries := 0
	if raw := strings.TrimSpace(s.m.GlobalProxy()); raw != "" {
		if list, err := traffic.ValidateProxyList(raw); err == nil {
			proxyEntries = len(list)
		}
	}
	writeJSON(w, 200, map[string]any{
		"noise_profile":          p.Name,
		"noise_rps":              p.RPS,
		"ua_pool_size":           len(p.UserAgents),
		"single_ua_set":          p.UserAgent != "",
		"default_header_names":   names,
		"tls_profile":            tlsProf.Name,
		"tls_profile_active":     tlsOn,
		"browser_stealth":        stealth.Enabled(),
		"browser_user_agent_set": stealth.BrowserUserAgent() != "",
		"global_proxy_entries":   proxyEntries,
	})
}
