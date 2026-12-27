-- Per-task redteam foothold/session ledger: the shells, remote-execution sessions
-- and pivots that workers record so later intents and the planner can reuse them.
-- Notes never store credentials (task_credentials holds accounts); the store caps
-- and redacts obvious secret assignments before writing.
CREATE TABLE IF NOT EXISTS task_rt_sessions (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id   BIGINT,
    host        TEXT NOT NULL,
    port        INTEGER,
    protocol    TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    username    TEXT NOT NULL DEFAULT '',
    privilege   TEXT NOT NULL DEFAULT '',
    pivot_from  TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active',
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_task_rt_sessions_task ON task_rt_sessions(task_id, id);

DROP TRIGGER IF EXISTS trg_task_rt_sessions_upd ON task_rt_sessions;
CREATE TRIGGER trg_task_rt_sessions_upd BEFORE UPDATE ON task_rt_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
