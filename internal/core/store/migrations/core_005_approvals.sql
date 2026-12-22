-- core_005_approvals.sql
--
-- 审批单。状态机：pending → approved → executing → succeeded/failed，
-- 另有 rejected / expired / abandoned。
--
-- 为什么 approval 状态必须落库而不是放内存：MCP 无会话，审批发生在管理端
-- （另一个请求、另一个人、可能另一个进程），执行发生在第三个请求。三处都
-- 只能靠库里的状态对齐。
--
-- args 存的是原始 JSON：execute 时必须按**当时批准的参数**执行，而不是
-- 调用方在 execute 时重新传一遍——那等于批准了 A、执行了 B。

CREATE TABLE IF NOT EXISTS approvals (
  id          TEXT PRIMARY KEY,
  token_id    TEXT NOT NULL,
  user_id     TEXT NOT NULL,
  machine_id  TEXT NOT NULL,
  tool        TEXT NOT NULL,
  args        TEXT NOT NULL,        -- 原始入参 JSON
  args_hash   TEXT NOT NULL,        -- 参数指纹
  state       TEXT NOT NULL,        -- pending/approved/rejected/executing/succeeded/failed/expired/abandoned
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  decided_at  TEXT,
  decided_by  TEXT,
  nonce_used  INTEGER NOT NULL DEFAULT 0,
  result      TEXT,
  finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_approvals_state ON approvals (state, created_at);
CREATE INDEX IF NOT EXISTS idx_approvals_user ON approvals (user_id, state);

-- 审计表补 approval_id：走过审批的调用要能从审计追到单号。
ALTER TABLE audit ADD COLUMN approval_id TEXT;
