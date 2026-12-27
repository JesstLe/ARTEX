package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeRedTeamSessionInput(t *testing.T) {
	if _, err := (RedTeamSessionInput{}).normalize(); err == nil {
		t.Error("empty host accepted")
	}
	for _, in := range []RedTeamSessionInput{
		{Host: "10.0.0.5", Kind: "bogus"},
		{Host: "10.0.0.5", Kind: "shell", Status: "whatever"},
		{Host: "10.0.0.5", Kind: "shell", Protocol: "icmp"},
		{Host: "10.0.0.5", Kind: "shell", Port: intp(70000)},
		{Host: "bad host", Kind: "shell"},
	} {
		if _, err := in.normalize(); err == nil {
			t.Errorf("invalid input accepted: %+v", in)
		}
	}
	got, err := (RedTeamSessionInput{Host: " DB.Corp.Test ", Kind: "SSH", Port: intp(22), Protocol: "TCP", Status: "", Notes: "login ok"}).normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "db.corp.test" || got.Kind != "ssh" || got.Protocol != "tcp" || got.Status != "active" || *got.Port != 22 {
		t.Errorf("normalized: %+v", got)
	}
	if v, err := (RedTeamSessionInput{Host: "192.0.2.10", Kind: "socks_pivot"}).normalize(); err != nil || v.Host != "192.0.2.10" {
		t.Errorf("documentation IP rejected: %+v %v", v, err)
	}
	if v, err := (RedTeamSessionInput{Host: "192.0.2.10", Kind: "shell", Port: intp(0)}).normalize(); err != nil || v.Port != nil {
		t.Errorf("port 0 should clear the port: %+v %v", v, err)
	}
}

func TestSanitizeRedTeamNotes(t *testing.T) {
	s := SanitizeRedTeamNotes("ssh ok password=hunter2 token: abc123 Authorization: Bearer xyz")
	for _, leaked := range []string{"hunter2", "abc123", "Bearer xyz"} {
		if strings.Contains(s, leaked) {
			t.Errorf("notes leaked %q: %s", leaked, s)
		}
	}
	if !strings.Contains(s, "[redacted]") || !strings.Contains(s, "ssh ok") {
		t.Errorf("unexpected notes: %s", s)
	}
	long := strings.Repeat("a", MaxRedTeamSessionNotesRunes+50)
	out := SanitizeRedTeamNotes(long)
	if utf8.RuneCountInString(out) != MaxRedTeamSessionNotesRunes+1 {
		t.Errorf("long notes not capped: %d runes", utf8.RuneCountInString(out))
	}
}
