package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// taskRedTeamSessions returns the redteam foothold/session ledger of a task.
// Read-only: rows are written only by the redteam_session worker tool. The
// response carries validated metadata fields; notes are already redacted and
// capped by the store.
func (s *Server) taskRedTeamSessions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	list, err := pg.ListRedTeamSessions(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.RedTeamSession{}
	}
	writeJSON(w, 200, map[string]any{"sessions": list})
}

// taskRedTeamKillchain returns the redteam kill-chain phase counters of a task
// (intent counts per workflow phase and state) plus a session status summary.
// Read-only operator view; no target data is included.
func (s *Server) taskRedTeamKillchain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	phases, err := pg.RedTeamKillchain(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := pg.ListRedTeamSessions(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	summary := map[string]int{"active": 0, "lost": 0, "closed": 0, "total": len(sessions)}
	for _, sess := range sessions {
		switch sess.Status {
		case "active", "lost", "closed":
			summary[sess.Status]++
		}
	}
	writeJSON(w, 200, map[string]any{"phases": phases, "sessions": summary})
}
