package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

// WebFetch's local client applies the stealth-layer request defaults from the
// active noise profile: the User-Agent pool and ARTEX_TARGET_HEADERS.
func TestWebFetchAppliesProfileDefaults(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{
		Name: "qa", RPS: 1000, Burst: 10, MaxPerHost: 2, MaxGlobal: 10,
		UserAgents: []string{"ua-pool-test"},
		Headers:    map[string]string{"accept-language": "en-US,en;q=0.9"},
	})
	var gotUA, gotLang, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotLang = r.Header.Get("Accept-Language")
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><p>hello</p></body></html>")
	}))
	defer srv.Close()

	tool := newLocalWebFetch(localWebFetchConfig{})
	res, err := tool.Call(t.Context(), json.RawMessage(`{"url":"`+srv.URL+`"}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("WebFetch: err=%v result=%q", err, res.Flatten())
	}
	if gotUA != "ua-pool-test" {
		t.Errorf("User-Agent = %q, want ua-pool-test", gotUA)
	}
	if gotLang != "en-US,en;q=0.9" {
		t.Errorf("Accept-Language = %q, want en-US,en;q=0.9", gotLang)
	}
	if gotAccept != "" {
		t.Errorf("Accept should stay unset (not in the profile): %q", gotAccept)
	}
	if res.Flatten() == "" {
		t.Error("empty WebFetch result")
	}

	// Off profile keeps the historical norma User-Agent and adds no headers.
	egress.SetProfile(egress.Profile{Name: "off"})
	tool = newLocalWebFetch(localWebFetchConfig{})
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`"}`), &actool.ToolContext{}); err != nil {
		t.Fatal(err)
	}
	if gotUA != "norma/0.4" || gotLang != "" {
		t.Errorf("off profile headers: UA=%q Accept-Language=%q, want norma/0.4 and empty", gotUA, gotLang)
	}
}
