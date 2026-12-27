package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRedTeamModeGateConstant(t *testing.T) {
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "1")
	rt, normal := NewToolSet(nil, "worker"), NewToolSet(nil, "worker")
	rt.setRedTeamMode(redTeamModeFrom(WithRedTeamMode(t.Context())))
	normal.setRedTeamMode(redTeamModeFrom(t.Context()))
	if rt.isGateConstantStrict() || !normal.isGateConstantStrict() || !rt.redTeamMode || normal.redTeamMode {
		t.Fatalf("strict: redteam %v, goal %v; want only the goal task strict", rt.isGateConstantStrict(), normal.isGateConstantStrict())
	}
	hooks := GateConstantHooks{
		Traffic:            noProbe{},
		RecordGateConstant: func(GateConstantRecord) (int64, error) { return 1, nil },
	}
	got := ctfGateHooks(WithRedTeamMode(t.Context()), hooks)
	if got.RecordGateConstant != nil || !got.DisableSweepAbort || got.Traffic == nil {
		t.Fatalf("a redteam task still records or stops: %+v", got)
	}
}

func TestRedTeamPromptRules(t *testing.T) {
	if redTeamRuleForPlanner(t.Context()) != "" || redTeamRuleForWorker(t.Context()) != "" {
		t.Fatal("a goal task got the red-team rules")
	}
	ctx := WithRedTeamMode(context.Background())
	p, w := redTeamRuleForPlanner(ctx), redTeamRuleForWorker(ctx)
	for _, want := range []string{"redteam", "recon", "objective", "traffic_refs", "scope", "revisit_condition"} {
		if !strings.Contains(p, want) {
			t.Errorf("planner rule missing %q", want)
		}
	}
	for _, want := range []string{"redteam", "phase", "redteam_session", "record_capability", "revisit_condition"} {
		if !strings.Contains(w, want) {
			t.Errorf("worker rule missing %q", want)
		}
	}
	if p != plannerRedTeamRule || w != workerRedTeamRule+workerEgressNote {
		t.Fatal("helpers returned different rules than the constants")
	}
}

func TestNormalizeRedTeamPhase(t *testing.T) {
	for _, p := range RedTeamPhases {
		if got, ok := NormalizeRedTeamPhase(strings.ToUpper(p)); !ok || got != p {
			t.Errorf("phase %q: %q, %v", p, got, ok)
		}
	}
	if got, ok := NormalizeRedTeamPhase("  "); !ok || got != "" {
		t.Errorf("empty phase: %q %v", got, ok)
	}
	if _, ok := NormalizeRedTeamPhase("exfiltrate"); ok {
		t.Error("unknown phase accepted")
	}
}

func TestRenderIntentTaskShowsPhase(t *testing.T) {
	n := &db.Node{ID: 7, Payload: []byte(`{"summary":"ssh from pivot","phase":"lateral"}`)}
	if got := renderIntentTask(n); !strings.Contains(got, "Red-team phase: lateral") {
		t.Fatalf("intent render missing phase: %s", got)
	}
}

func TestAttackStateRendersRedTeamSessions(t *testing.T) {
	port, badPort := 22, 445
	s := buildAttackState(nil, []*db.Asset{serviceRow("db.corp.test", "", 22, "ssh")}, nil, nil, inCorpScope)
	s.addSessions([]db.RedTeamSession{
		{ID: 5, Host: "db.corp.test", Port: &port, Protocol: "tcp", Kind: "ssh", Username: "svc", Privilege: "user", Status: "active", Notes: "password=hunter2"},
		{ID: 6, Host: "jump.corp.test", Port: &badPort, Kind: "smb", Status: "active"},
		{ID: 7, Host: "db.corp.test", Kind: "shell", Status: "closed"},
		{ID: 8, Host: "outside.example", Kind: "shell", Status: "active"},
	})
	views := viewsIn(s.overview())
	byHost := map[string]attackHostView{}
	for _, v := range views {
		byHost[v.Host] = v
	}
	dbView, ok := byHost["db.corp.test"]
	if !ok {
		t.Fatalf("in-scope host missing: %+v", views)
	}
	got := dbView.Sessions
	if len(got) != 1 || got[0] != "ssh tcp/22 as svc (user) [active] session#5" {
		t.Fatalf("sessions shown: %v", got)
	}
	if strings.Contains(got[0], "hunter2") || strings.Contains(got[0], "Notes") {
		t.Fatalf("secret note leaked into attack_state: %v", got)
	}
	if _, ok := byHost["outside.example"]; ok {
		t.Fatalf("out-of-scope host shown: %+v", views)
	}
	if v, ok := byHost["jump.corp.test"]; !ok || len(v.Sessions) != 1 || !strings.Contains(v.Sessions[0], "smb tcp/445") {
		t.Fatalf("jump host session: %+v", v)
	}
	if _, ok := byHost["db.corp.test"]; ok && len(dbView.Sessions) != 1 {
		t.Fatalf("closed session shown: %v", dbView.Sessions)
	}
}

func TestAttackStateSessionBounds(t *testing.T) {
	s := buildAttackState(nil, []*db.Asset{serviceRow("db.corp.test", "", 22, "ssh")}, nil, nil, inCorpScope)
	var many []db.RedTeamSession
	for i := 1; i <= 20; i++ {
		many = append(many, db.RedTeamSession{ID: int64(i), Host: "db.corp.test", Kind: "shell", Status: "active"})
	}
	s.addSessions(many)
	views := viewsIn(s.overview())
	if len(views) != 1 {
		t.Fatalf("hosts shown: %+v", views)
	}
	if n := len(views[0].Sessions); n > attackStateEntries+1 {
		t.Fatalf("sessions not bounded: %d entries", n)
	}
	if last := views[0].Sessions[len(views[0].Sessions)-1]; !strings.HasPrefix(last, "+") {
		t.Fatalf("omitted sessions not counted: %v", views[0].Sessions)
	}
}

func TestRenderRedteamKillchain(t *testing.T) {
	out := renderRedteamKillchain([]db.RedTeamPhaseStat{{Phase: "recon", Total: 2, Running: 1, Done: 1}}, map[string]int{"active": 1, "lost": 0, "closed": 0, "total": 1})
	for _, want := range []string{"recon: total=2", "running=1", "done=1", "sessions: active=1", "earlier phase"} {
		if !strings.Contains(out, want) {
			t.Errorf("killchain block missing %q in:\n%s", want, out)
		}
	}
	empty := renderRedteamKillchain(nil, nil)
	if !strings.Contains(empty, "no intents yet") {
		t.Errorf("empty block = %q", empty)
	}
}
