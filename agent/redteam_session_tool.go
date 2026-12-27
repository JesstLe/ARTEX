package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// redteamSession is the redteam-mode foothold/session ledger tool. Workers record
// the shells, remote-execution sessions and pivots they obtained so later intents
// and the planner's attack_state can reuse them instead of winning them again.
// It records metadata only; credentials belong in save_task_credential.
func (t *ToolSet) redteamSession() actool.CoreTool {
	return t.writeExpTool("redteam_session",
		"Record, update, close or list the footholds/sessions of this task in redteam mode: shells, SSH, SMB/WinRM sessions, meterpreter sessions and SOCKS pivots obtained on in-scope hosts. Record a session as soon as you obtain it so later intents can reuse it (attack_state lists them per host), and close it when it no longer works. Metadata only — NEVER put passwords, hashes, tickets, tokens or keys into notes; save accounts with save_task_credential. Actions: list (no id), upsert (create, or update when id is given), update (id required, only the fields you pass change), close (id required).",
		obj(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"list", "upsert", "update", "close"}, "description": "list | upsert | update | close"},
			"id":         map[string]any{"type": "integer", "description": "session id returned by upsert; required for update/close, optional for upsert (update in place)"},
			"host":       str("host name or IP of the target host the session is on"),
			"port":       map[string]any{"type": "integer", "description": "service port of the session (1-65535, optional)"},
			"protocol":   map[string]any{"type": "string", "enum": []string{"tcp", "udp"}, "description": "transport protocol (optional)"},
			"kind":       map[string]any{"type": "string", "enum": []string{"shell", "ssh", "smb", "winrm", "meterpreter", "socks_pivot", "other"}, "description": "session kind"},
			"username":   str("account the session runs as (optional)"),
			"privilege":  str("proven privilege of the session, e.g. user, admin, root, system (optional)"),
			"pivot_from": str("host this session is reached from, when it is a pivot (optional)"),
			"status":     map[string]any{"type": "string", "enum": []string{"active", "lost", "closed"}, "description": "session status (default active)"},
			"notes":      str("short non-secret context; caps at 2000 characters and masks obvious password=/token= assignments"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string `json:"action"`
				ID        int64  `json:"id"`
				Host      string `json:"host"`
				Port      *int   `json:"port"`
				Protocol  string `json:"protocol"`
				Kind      string `json:"kind"`
				Username  string `json:"username"`
				Privilege string `json:"privilege"`
				PivotFrom string `json:"pivot_from"`
				Status    string `json:"status"`
				Notes     string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.ts == nil {
				return actool.Errorf("redteam_session is not enabled: task store is not initialized"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				var err error
				taskID, err = t.ts.TaskID()
				if err != nil || taskID <= 0 {
					return actool.Errorf("redteam_session is only available inside a task"), nil
				}
				t.taskID = taskID
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				action = "list"
			}
			switch action {
			case "list":
				list, err := t.ts.ListRedTeamSessions(taskID)
				if err != nil {
					return actool.Errorf("redteam_session list failed: " + err.Error()), nil
				}
				if list == nil {
					list = []db.RedTeamSession{}
				}
				return jsonResult(map[string]any{"sessions": list})
			case "upsert":
				if a.ID > 0 {
					return t.redteamUpdateSession(taskID, a.ID, a.Host, a.Port, a.Protocol, a.Kind, a.Username, a.Privilege, a.PivotFrom, a.Status, a.Notes)
				}
				var intentID *int64
				if t.ownerNode > 0 {
					id := t.ownerNode
					intentID = &id
				}
				s, err := t.ts.CreateRedTeamSession(taskID, db.RedTeamSessionInput{
					IntentID: intentID, Host: a.Host, Port: a.Port, Protocol: a.Protocol, Kind: a.Kind,
					Username: a.Username, Privilege: a.Privilege, PivotFrom: a.PivotFrom, Status: a.Status, Notes: a.Notes,
				})
				if err != nil {
					return actool.Errorf("redteam_session upsert failed: " + err.Error()), nil
				}
				return jsonResult(s)
			case "update":
				if a.ID <= 0 {
					return actool.Errorf("redteam_session update requires id"), nil
				}
				return t.redteamUpdateSession(taskID, a.ID, a.Host, a.Port, a.Protocol, a.Kind, a.Username, a.Privilege, a.PivotFrom, a.Status, a.Notes)
			case "close":
				if a.ID <= 0 {
					return actool.Errorf("redteam_session close requires id"), nil
				}
				s, err := t.ts.CloseRedTeamSession(taskID, a.ID)
				if err != nil {
					return actool.Errorf("redteam_session close failed: " + err.Error()), nil
				}
				return jsonResult(s)
			default:
				return actool.Errorf("action must be list, upsert, update or close"), nil
			}
		})
}

// redteamUpdateSession applies a partial update: only non-empty fields replace the
// stored values of the task-scoped session.
func (t *ToolSet) redteamUpdateSession(taskID, id int64, host string, port *int, protocol, kind, username, privilege, pivotFrom, status, notes string) (actool.Result, error) {
	cur, err := t.ts.GetRedTeamSession(taskID, id)
	if err != nil {
		return actool.Errorf("redteam_session: " + err.Error()), nil
	}
	in := db.RedTeamSessionInput{
		IntentID: cur.IntentID, Host: cur.Host, Port: cur.Port, Protocol: cur.Protocol, Kind: cur.Kind,
		Username: cur.Username, Privilege: cur.Privilege, PivotFrom: cur.PivotFrom, Status: cur.Status, Notes: cur.Notes,
	}
	if strings.TrimSpace(host) != "" {
		in.Host = host
	}
	if port != nil {
		in.Port = port
	}
	if strings.TrimSpace(protocol) != "" {
		in.Protocol = protocol
	}
	if strings.TrimSpace(kind) != "" {
		in.Kind = kind
	}
	if strings.TrimSpace(username) != "" {
		in.Username = username
	}
	if strings.TrimSpace(privilege) != "" {
		in.Privilege = privilege
	}
	if strings.TrimSpace(pivotFrom) != "" {
		in.PivotFrom = pivotFrom
	}
	if strings.TrimSpace(status) != "" {
		in.Status = status
	}
	if strings.TrimSpace(notes) != "" {
		in.Notes = notes
	}
	s, err := t.ts.UpdateRedTeamSession(taskID, id, in)
	if err != nil {
		return actool.Errorf("redteam_session update failed: " + err.Error()), nil
	}
	return jsonResult(s)
}
