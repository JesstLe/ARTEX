package agent

import (
	"context"
	"strings"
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
		return workerRedTeamRule
	}
	return ""
}
