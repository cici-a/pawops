-- core_001_init.sql
--
-- 控制面自己的表。这些不属于任何模块，所以由 store 内置迁移建，先于所有
-- 模块迁移执行（模块表可能引用 machines）。
--
-- 与 P1-PLAN.md §3 一一对应。

CREATE TABLE IF NOT EXISTS machines (
  machine_id        TEXT PRIMARY KEY,
  machine_id_source TEXT NOT NULL DEFAULT 'declared', -- declared（下载时指定）/ self（agent 自报）
  platform          TEXT NOT NULL,
  agent_version     TEXT NOT NULL,
  capabilities      TEXT NOT NULL DEFAULT '[]',       -- JSON array
  whitelist         TEXT NOT NULL DEFAULT '{}',       -- JSON
  whitelist_version INTEGER NOT NULL DEFAULT 0,
  applied_version   INTEGER NOT NULL DEFAULT 0,
  secret_hash       TEXT NOT NULL,                    -- SHA-256(secret)，明文不落库
  enrolled_at       TEXT NOT NULL,
  last_seen_at      TEXT
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
  token_hash  TEXT PRIMARY KEY,
  machine_id  TEXT,                                   -- 可空：不填则首次使用时绑定
  expires_at  TEXT NOT NULL,
  used_at     TEXT,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  prefix      TEXT NOT NULL,
  hash        TEXT NOT NULL UNIQUE,
  scopes      TEXT NOT NULL,        -- JSON array，"module.perm"
  user_id     TEXT NOT NULL,
  expires_at  TEXT,
  revoked_at  TEXT,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id          TEXT PRIMARY KEY,
  machine_id  TEXT NOT NULL,
  kind        TEXT NOT NULL,
  payload     TEXT NOT NULL,
  state       TEXT NOT NULL,        -- pending / running / done / failed / expired
  created_at  TEXT NOT NULL,
  deadline_at TEXT NOT NULL,
  finished_at TEXT,
  result      TEXT
);

CREATE INDEX IF NOT EXISTS idx_tasks_pending  ON tasks (machine_id, state, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_finished ON tasks (state, finished_at);

CREATE TABLE IF NOT EXISTS audit (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ts             TEXT NOT NULL,
  actor_user_id  TEXT NOT NULL,
  token_id       TEXT NOT NULL,
  machine_id     TEXT,
  module         TEXT NOT NULL,
  tool           TEXT NOT NULL,
  params_summary TEXT NOT NULL,     -- 脱敏后的参数摘要，截断 512 字节
  deny_layer     TEXT,
  result_code    TEXT NOT NULL,
  duration_ms    INTEGER NOT NULL,
  bytes_out      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit (ts);
