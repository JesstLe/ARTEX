package db

import (
	"context"
)

// RedTeamPhaseStat is the per-phase kill-chain counter of a redteam task,
// aggregated from intent nodes: an intent carries its phase in payload.phase.
type RedTeamPhaseStat struct {
	Phase     string `json:"phase"`
	Total     int    `json:"total"`
	Open      int    `json:"open"`
	Running   int    `json:"running"`
	Paused    int    `json:"paused"`
	Done      int    `json:"done"`
	Blocked   int    `json:"blocked"`
	Exhausted int    `json:"exhausted"`
	Stopped   int    `json:"stopped"`
}

// RedTeamKillchain returns one counter per workflow phase in phase order
// (recon, exploit, foothold, privesc, lateral, persistence, objective), plus an
// "untagged" row for intents without a phase. Phases with no intents are
// included with zero counts.
func (d *DB) RedTeamKillchain(taskID int64) ([]RedTeamPhaseStat, error) {
	rows, err := d.QueryContext(context.Background(), `
		SELECT COALESCE(NULLIF(n.payload->>'phase',''), 'untagged') AS phase,
		       n.state, count(*)
		FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.id = $1 AND n.kind = 'intent'
		GROUP BY 1, 2`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	order := []string{"recon", "exploit", "foothold", "privesc", "lateral", "persistence", "objective", "untagged"}
	stats := make(map[string]*RedTeamPhaseStat, len(order))
	out := make([]RedTeamPhaseStat, 0, len(order))
	for _, p := range order {
		out = append(out, RedTeamPhaseStat{Phase: p})
	}
	idx := make(map[string]int, len(order))
	for i, p := range order {
		idx[p] = i
		stats[p] = &out[i]
	}
	for rows.Next() {
		var phase, state string
		var count int
		if err := rows.Scan(&phase, &state, &count); err != nil {
			return nil, err
		}
		st, ok := stats[phase]
		if !ok {
			// Unknown phase written by an older/newer build: append it at the end.
			out = append(out, RedTeamPhaseStat{Phase: phase})
			stats[phase] = &out[len(out)-1]
			st = stats[phase]
		}
		st.Total += count
		switch state {
		case "open":
			st.Open += count
		case "running":
			st.Running += count
		case "paused":
			st.Paused += count
		case "done":
			st.Done += count
		case "blocked":
			st.Blocked += count
		case "exhausted":
			st.Exhausted += count
		case "stopped":
			st.Stopped += count
		}
	}
	return out, rows.Err()
}

// RedTeamKillchain wraps DB.RedTeamKillchain for the task-bound ExplorationStore.
func (s *ExplorationStore) RedTeamKillchain(taskID int64) ([]RedTeamPhaseStat, error) {
	return s.db.RedTeamKillchain(taskID)
}

// RedTeamSessionSummary returns the active/lost/closed session counts of a task.
func (d *DB) RedTeamSessionSummary(taskID int64) (map[string]int, error) {
	list, err := d.ListRedTeamSessions(taskID)
	if err != nil {
		return nil, err
	}
	out := map[string]int{"active": 0, "lost": 0, "closed": 0, "total": len(list)}
	for _, sess := range list {
		switch sess.Status {
		case "active", "lost", "closed":
			out[sess.Status]++
		}
	}
	return out, nil
}

// RedTeamSessionSummary wraps DB.RedTeamSessionSummary.
func (s *ExplorationStore) RedTeamSessionSummary(taskID int64) (map[string]int, error) {
	return s.db.RedTeamSessionSummary(taskID)
}
