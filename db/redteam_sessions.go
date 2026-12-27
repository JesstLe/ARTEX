package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// RedTeamSession is one foothold/session record of a task in redteam mode: a shell,
// remote-execution session or network pivot that a worker obtained on an in-scope
// host and that later intents can reuse. It carries no credentials: accounts stay in
// task_credentials and must never be copied into Notes.
type RedTeamSession struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	IntentID  *int64    `json:"intent_id,omitempty"`
	Host      string    `json:"host"`
	Port      *int      `json:"port,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	Kind      string    `json:"kind"`
	Username  string    `json:"username,omitempty"`
	Privilege string    `json:"privilege,omitempty"`
	PivotFrom string    `json:"pivot_from,omitempty"`
	Status    string    `json:"status"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RedTeamSessionInput is one create/update payload for the session ledger.
type RedTeamSessionInput struct {
	IntentID  *int64
	Host      string
	Port      *int
	Protocol  string
	Kind      string
	Username  string
	Privilege string
	PivotFrom string
	Status    string
	Notes     string
}

const (
	MaxRedTeamSessionNotesRunes = 2000
	maxRedTeamSessionFieldRunes = 128
	maxRedTeamHostRunes         = 253
)

var (
	// ErrRedTeamSessionInvalid is returned when a session record fails validation.
	ErrRedTeamSessionInvalid = errors.New("invalid redteam session")
	// ErrRedTeamSessionNotFound is returned when a task-scoped session id does not exist.
	ErrRedTeamSessionNotFound = errors.New("redteam session not found")

	redTeamSessionKinds = map[string]bool{
		"shell": true, "ssh": true, "smb": true, "winrm": true,
		"meterpreter": true, "socks_pivot": true, "other": true,
	}
	redTeamSessionStatuses = map[string]bool{"active": true, "lost": true, "closed": true}
	redTeamSessionProtos   = map[string]bool{"": true, "tcp": true, "udp": true}

	redTeamHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)
	// redTeamSecretAssignRe masks the common "password=..." / "token: ..." shapes
	// in free-text notes so a copied command line does not become a plaintext secret
	// at rest or in the agent context.
	redTeamSecretAssignRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)\b(\s*[:=]\s*)([^\s,;]+)`)
)

func normalizeRedTeamHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", fmt.Errorf("%w: host is required", ErrRedTeamSessionInvalid)
	}
	h = strings.Trim(h, "[]")
	if len(h) > maxRedTeamHostRunes {
		return "", fmt.Errorf("%w: host exceeds %d characters", ErrRedTeamSessionInvalid, maxRedTeamHostRunes)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String(), nil
	}
	if !redTeamHostRe.MatchString(h) {
		return "", fmt.Errorf("%w: host %q is not an IP address or host name", ErrRedTeamSessionInvalid, raw)
	}
	return h, nil
}

// SanitizeRedTeamNotes caps the note length and masks obvious secret assignments.
// It is best-effort hygiene, not a substitute for recording accounts in
// task_credentials.
func SanitizeRedTeamNotes(raw string) string {
	s := strings.ToValidUTF8(strings.TrimSpace(raw), "?")
	s = redTeamSecretAssignRe.ReplaceAllString(s, "${1}${2}[redacted]")
	if utf8.RuneCountInString(s) > MaxRedTeamSessionNotesRunes {
		r := []rune(s)
		s = string(r[:MaxRedTeamSessionNotesRunes]) + "…"
	}
	return s
}

func (in RedTeamSessionInput) normalize() (RedTeamSessionInput, error) {
	host, err := normalizeRedTeamHost(in.Host)
	if err != nil {
		return in, err
	}
	in.Host = host
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if !redTeamSessionKinds[in.Kind] {
		return in, fmt.Errorf("%w: kind must be shell, ssh, smb, winrm, meterpreter, socks_pivot or other", ErrRedTeamSessionInvalid)
	}
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "active"
	}
	if !redTeamSessionStatuses[in.Status] {
		return in, fmt.Errorf("%w: status must be active, lost or closed", ErrRedTeamSessionInvalid)
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if !redTeamSessionProtos[in.Protocol] {
		return in, fmt.Errorf("%w: protocol must be tcp, udp or empty", ErrRedTeamSessionInvalid)
	}
	if in.Port != nil {
		p := *in.Port
		if p == 0 {
			in.Port = nil
		} else if p < 1 || p > 65535 {
			return in, fmt.Errorf("%w: port must be 1-65535", ErrRedTeamSessionInvalid)
		}
	}
	if in.IntentID != nil && *in.IntentID <= 0 {
		in.IntentID = nil
	}
	for name, v := range map[string]*string{
		"username": &in.Username, "privilege": &in.Privilege, "pivot_from": &in.PivotFrom,
	} {
		*v = strings.TrimSpace(*v)
		if utf8.RuneCountInString(*v) > maxRedTeamSessionFieldRunes {
			return in, fmt.Errorf("%w: %s exceeds %d characters", ErrRedTeamSessionInvalid, name, maxRedTeamSessionFieldRunes)
		}
	}
	in.Notes = SanitizeRedTeamNotes(in.Notes)
	return in, nil
}

const redTeamSessionCols = `id, task_id, intent_id, host, port, protocol, kind, username, privilege, pivot_from, status, notes, created_at, updated_at`

func scanRedTeamSession(sc interface{ Scan(...any) error }) (RedTeamSession, error) {
	var s RedTeamSession
	var port sql.NullInt64
	var intent sql.NullInt64
	err := sc.Scan(&s.ID, &s.TaskID, &intent, &s.Host, &port, &s.Protocol, &s.Kind,
		&s.Username, &s.Privilege, &s.PivotFrom, &s.Status, &s.Notes, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, err
	}
	if port.Valid {
		p := int(port.Int64)
		s.Port = &p
	}
	if intent.Valid {
		i := intent.Int64
		s.IntentID = &i
	}
	return s, nil
}

// CreateRedTeamSession inserts a validated session for the task.
func (d *DB) CreateRedTeamSession(taskID int64, in RedTeamSessionInput) (RedTeamSession, error) {
	if taskID <= 0 {
		return RedTeamSession{}, fmt.Errorf("%w: task id is required", ErrRedTeamSessionInvalid)
	}
	in, err := in.normalize()
	if err != nil {
		return RedTeamSession{}, err
	}
	row := d.QueryRowContext(context.Background(), `
		INSERT INTO task_rt_sessions (task_id, intent_id, host, port, protocol, kind, username, privilege, pivot_from, status, notes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING `+redTeamSessionCols,
		taskID, in.IntentID, in.Host, in.Port, in.Protocol, in.Kind, in.Username, in.Privilege, in.PivotFrom, in.Status, in.Notes)
	return scanRedTeamSession(row)
}

// UpdateRedTeamSession replaces the validated fields of an existing task-scoped session.
func (d *DB) UpdateRedTeamSession(taskID, id int64, in RedTeamSessionInput) (RedTeamSession, error) {
	if taskID <= 0 || id <= 0 {
		return RedTeamSession{}, fmt.Errorf("%w: task id and session id are required", ErrRedTeamSessionInvalid)
	}
	in, err := in.normalize()
	if err != nil {
		return RedTeamSession{}, err
	}
	row := d.QueryRowContext(context.Background(), `
		UPDATE task_rt_sessions
		SET intent_id=$3, host=$4, port=$5, protocol=$6, kind=$7, username=$8, privilege=$9, pivot_from=$10, status=$11, notes=$12, updated_at=now()
		WHERE id=$1 AND task_id=$2
		RETURNING `+redTeamSessionCols,
		id, taskID, in.IntentID, in.Host, in.Port, in.Protocol, in.Kind, in.Username, in.Privilege, in.PivotFrom, in.Status, in.Notes)
	s, err := scanRedTeamSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RedTeamSession{}, ErrRedTeamSessionNotFound
	}
	return s, err
}

// CloseRedTeamSession marks a task-scoped session as closed.
func (d *DB) CloseRedTeamSession(taskID, id int64) (RedTeamSession, error) {
	if taskID <= 0 || id <= 0 {
		return RedTeamSession{}, fmt.Errorf("%w: task id and session id are required", ErrRedTeamSessionInvalid)
	}
	row := d.QueryRowContext(context.Background(), `
		UPDATE task_rt_sessions SET status='closed', updated_at=now()
		WHERE id=$1 AND task_id=$2
		RETURNING `+redTeamSessionCols, id, taskID)
	s, err := scanRedTeamSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RedTeamSession{}, ErrRedTeamSessionNotFound
	}
	return s, err
}

// GetRedTeamSession returns one task-scoped session.
func (d *DB) GetRedTeamSession(taskID, id int64) (RedTeamSession, error) {
	row := d.QueryRowContext(context.Background(),
		`SELECT `+redTeamSessionCols+` FROM task_rt_sessions WHERE id=$1 AND task_id=$2`, id, taskID)
	s, err := scanRedTeamSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RedTeamSession{}, ErrRedTeamSessionNotFound
	}
	return s, err
}

// ListRedTeamSessions lists a task's sessions, oldest first.
func (d *DB) ListRedTeamSessions(taskID int64) ([]RedTeamSession, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT `+redTeamSessionCols+` FROM task_rt_sessions WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RedTeamSession
	for rows.Next() {
		s, err := scanRedTeamSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Thin wrappers on ExplorationStore: the ToolSet already holds the task's
// exploration store, so the redteam_session tool needs no extra wiring.

func (s *ExplorationStore) CreateRedTeamSession(taskID int64, in RedTeamSessionInput) (RedTeamSession, error) {
	return s.db.CreateRedTeamSession(taskID, in)
}

func (s *ExplorationStore) UpdateRedTeamSession(taskID, id int64, in RedTeamSessionInput) (RedTeamSession, error) {
	return s.db.UpdateRedTeamSession(taskID, id, in)
}

func (s *ExplorationStore) CloseRedTeamSession(taskID, id int64) (RedTeamSession, error) {
	return s.db.CloseRedTeamSession(taskID, id)
}

func (s *ExplorationStore) GetRedTeamSession(taskID, id int64) (RedTeamSession, error) {
	return s.db.GetRedTeamSession(taskID, id)
}

func (s *ExplorationStore) ListRedTeamSessions(taskID int64) ([]RedTeamSession, error) {
	return s.db.ListRedTeamSessions(taskID)
}
