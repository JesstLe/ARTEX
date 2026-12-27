package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Red-team task mode (db.TaskModeRedTeam): an opt-in mode for authorized,
// scope-bounded network penetration-testing engagements. It reuses the existing
// engine, scope rules, target gate, sandbox, approvals (Turbo), budgets, secret
// masking and evidence model; it only changes the pacing defaults (like ctf mode),
// adds workflow guidance to the planner and worker prompts, an optional phase tag
// on intents, and a task-scoped foothold/session ledger.

type redTeamModeKey struct{}

// WithRedTeamMode marks a run of a task in redteam mode (db.TaskModeRedTeam).
func WithRedTeamMode(ctx context.Context) context.Context {
	return context.WithValue(ctx, redTeamModeKey{}, true)
}

func redTeamModeFrom(ctx context.Context) bool {
	on, _ := ctx.Value(redTeamModeKey{}).(bool)
	return on
}

// setRedTeamMode turns the strict constant-gate rules off for a redteam task,
// whatever the environment or the wording of the goal says. Like ctf mode, a redteam
// task runs no automatic reporter, so findings without bound traffic get the same
// note (t.ctfMode).
func (t *ToolSet) setRedTeamMode(on bool) {
	if on {
		t.redTeamMode = true
		t.ctfMode = true
		t.SetGateConstantStrict(false)
	}
}

// RedTeamPhases is the closed vocabulary of workflow phases an intent may carry in
// redteam mode. The order is the intended sequence of a kill-chain engagement.
var RedTeamPhases = []string{
	"recon", "exploit", "foothold", "privesc", "lateral", "persistence", "objective",
}

// NormalizeRedTeamPhase validates and normalizes an optional intent phase. An empty
// phase is allowed (the intent has no phase); any other value must be one of
// RedTeamPhases.
func NormalizeRedTeamPhase(raw string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "", true
	}
	for _, ok := range RedTeamPhases {
		if p == ok {
			return p, true
		}
	}
	return "", false
}

// plannerRedTeamRule is appended by code to the planner system prompt in redteam
// mode. It is data- and workflow-level guidance only: scope, target gate, sandbox,
// approvals, budgets and evidence rules stay unchanged.
const plannerRedTeamRule = "\n\n**Red-team engagement mode (redteam) — workflow rules:**\n" +
	"- This task runs in redteam mode for an authorized, scope-bounded engagement: the pacing relaxations of ctf mode apply; task scope, target gate, sandbox, approvals, budgets, secret masking and evidence rules stay exactly as in other modes.\n" +
	"- Work through the engagement phases in order: recon → exploit → foothold → privesc → lateral → persistence → objective. Tag each intent with the `phase` it advances (recon|exploit|foothold|privesc|lateral|persistence|objective).\n" +
	"- Dispatch dependent steps serially: keep the chain as TodoWrite items and add the next intent only once the previous step's facts are in; use the attack_state host entries (verified_access_levels, principals, pivot_edges, sessions) before adding a direction for a host that already has a held access or session.\n" +
	"- Every intent must let the worker prove what it obtained with recorded evidence: traffic_refs, or a tool_output fact tied to a recorded tool_result. A capability claimed without proof stays unverified.\n" +
	"- Stay inside the declared task scope. No out-of-scope pivots; destructive actions only when the goal explicitly requires them. When a phase is blocked, have a worker record a blocked fact with `revisit_condition` and move to work that does not depend on it.\n" +
	"- Never put generated passwords, tokens or keys into facts, summaries or session notes: saved accounts belong in task credentials and footholds in the redteam session ledger.\n" +
	"- For low-footprint operation (pacing, egress hygiene, header hygiene, cleanup), follow the redteam-stealth skill and any [Noise profile: ...] block exactly; never exceed the configured noise profile or bypass the task's egress proxy."

// workerRedTeamRule is appended to the worker system prompt in redteam mode.
const workerRedTeamRule = "\n\n**Red-team engagement mode (redteam) — workflow rules:**\n" +
	"- This task runs in redteam mode for an authorized, scope-bounded engagement: task scope, target gate, sandbox, approvals, budgets, secret masking and evidence rules stay exactly as in other modes.\n" +
	"- Your intent carries a `phase` (recon, exploit, foothold, privesc, lateral, persistence or objective) when the planner set one: do that phase's work and nothing beyond it.\n" +
	"- Every fact or finding must carry recorded evidence: traffic_refs, or a tool_output tied to a recorded tool_result. Record an obtained access with record_capability (grants) and a foothold or pivot with redteam_session (host, port, kind, username, privilege, status) so later intents can reuse it.\n" +
	"- Start from the accesses, sessions and pivot_edges already listed in attack_state for the hosts of your intent instead of repeating work.\n" +
	"- Stay inside the declared task scope. No out-of-scope pivots; destructive actions only when the intent or goal asks for them.\n" +
	"- When a phase is blocked, record a blocked fact with `revisit_condition` and stop; do not retry blindly.\n" +
	"- Never write generated passwords, tokens or keys into facts or session notes: saved accounts go to save_task_credential.\n" +
	"- For low-footprint operation (pacing, egress hygiene, header hygiene, cleanup), follow the redteam-stealth skill and any [Noise profile: ...] block exactly; never exceed the configured noise profile or bypass the task's egress proxy."

// workerEgressNote tells redteam workers how non-proxy-aware binaries reach
// targets through the task egress proxy (the worker container has no default route).
const workerEgressNote = "\n- Worker egress: this container has no default route. HTTP clients honor HTTP_PROXY/ALL_PROXY; for non-proxy-aware binaries (hydra, ncrack, smbclient, ldapsearch, impacket scripts, nc, ssh without ProxyCommand) run them through `artex-proxy-run <command> [args...]`, which sends them through the task proxy with proxychains4."

// redTeamRuleForPlanner returns the planner addendum when the run is in redteam mode.
func redTeamRuleForPlanner(ctx context.Context) string {
	if redTeamModeFrom(ctx) {
		return plannerRedTeamRule
	}
	return ""
}

// redTeamRuleForWorker returns the worker addendum when the run is in redteam mode.
func redTeamRuleForWorker(ctx context.Context) string {
	if redTeamModeFrom(ctx) {
		return workerRedTeamRule + workerEgressNote
	}
	return ""
}

// redteamKillchainBlock renders the current kill-chain progress for the planner
// system prompt. It is code-owned, bounded and only present in redteam mode when
// the task store is available.
func redteamKillchainBlock(ctx context.Context, ts *db.ExplorationStore) string {
	if !redTeamModeFrom(ctx) || ts == nil {
		return ""
	}
	taskID, err := ts.TaskID()
	if err != nil || taskID <= 0 {
		return ""
	}
	phases, err := ts.RedTeamKillchain(taskID)
	if err != nil {
		return ""
	}
	summary, err := ts.RedTeamSessionSummary(taskID)
	if err != nil {
		summary = nil
	}
	return renderRedteamKillchain(phases, summary)
}

// renderRedteamKillchain builds the bounded progress block (pure; tested).
func renderRedteamKillchain(phases []db.RedTeamPhaseStat, sessions map[string]int) string {
	var b strings.Builder
	b.WriteString("\n\n[Red-team kill-chain progress (computed from this task's intents and session ledger):]\n")
	any := false
	for _, p := range phases {
		if p.Total == 0 {
			continue
		}
		any = true
		fmt.Fprintf(&b, "- %s: total=%d open=%d running=%d paused=%d done=%d blocked=%d exhausted=%d stopped=%d\n",
			p.Phase, p.Total, p.Open, p.Running, p.Paused, p.Done, p.Blocked, p.Exhausted, p.Stopped)
	}
	if !any {
		b.WriteString("- no intents yet: start at the recon phase, then exploit, foothold, privesc, lateral, persistence, objective in order.\n")
	} else {
		b.WriteString("Use this to choose the next phase: prefer an earlier phase that still has open/running work or no completed intent before dispatching later-phase intents; tag every new intent with its phase.\n")
	}
	if sessions != nil {
		fmt.Fprintf(&b, "- sessions: active=%d lost=%d closed=%d total=%d (reuse active sessions/pivots before creating new footholds)\n",
			sessions["active"], sessions["lost"], sessions["closed"], sessions["total"])
	}
	return b.String()
}
