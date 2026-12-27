package server

import "github.com/Autumn-27/artex/db"

// ctf reports whether the task runs in ctf mode. The mode is fixed at creation.
func (t *Task) ctf() bool { return t != nil && t.TaskMode == db.TaskModeCTF }

// redteam reports whether the task runs in redteam mode (authorized, scope-bounded
// network penetration testing). The mode is fixed at creation.
func (t *Task) redteam() bool { return t != nil && t.TaskMode == db.TaskModeRedTeam }

// labPaced reports whether the task uses the pacing relaxations shared by the
// isolated-lab modes (ctf and redteam). Scope, target gate, egress, credentials,
// approvals, budgets and sandbox are unchanged.
func (t *Task) labPaced() bool { return t.ctf() || t.redteam() }

// ctfTask is Task.ctf by task id, false for an unknown task.
func (m *Manager) ctfTask(taskID string) bool {
	if m == nil {
		return false
	}
	t, _ := m.Task(taskID)
	return t.ctf()
}

// labPacedTask is Task.labPaced by task id, false for an unknown task. It covers the
// pacing-relaxed modes (ctf and redteam) for proxies and loops that key off the task.
func (m *Manager) labPacedTask(taskID string) bool {
	if m == nil {
		return false
	}
	t, _ := m.Task(taskID)
	return t.labPaced()
}
