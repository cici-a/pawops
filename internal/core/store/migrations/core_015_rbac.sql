-- core_015_rbac.sql
--
-- 账号/角色/会话/菜单权限/token 新模型。全部采用新增式迁移：
-- 旧列旧表保留，过渡期双写，旧二进制回滚仍能读取。

ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN role_id TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN last_login_at TEXT NOT NULL DEFAULT '';

ALTER TABLE tokens ADD COLUMN perm_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE tokens ADD COLUMN legacy INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS roles (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  enabled     INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id TEXT NOT NULL,
  perm    TEXT NOT NULL,
  PRIMARY KEY (role_id, perm),
  FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_denies (
  user_id TEXT NOT NULL,
  perm    TEXT NOT NULL,
  PRIMARY KEY (user_id, perm),
  FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_query_denies (
  user_id    TEXT NOT NULL,
  machine_id TEXT NOT NULL DEFAULT '',
  command    TEXT NOT NULL,
  PRIMARY KEY (user_id, machine_id, command),
  FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  last_seen_at TEXT NOT NULL DEFAULT '',
  revoked_at  TEXT,
  FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS token_permissions (
  token_id TEXT NOT NULL,
  perm     TEXT NOT NULL,
  PRIMARY KEY (token_id, perm),
  FOREIGN KEY (token_id) REFERENCES tokens(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS admin_credentials (
  user_id       TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- 新模型 token 一账号只允许一个有效；legacy token 不参与该唯一约束。
CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens_one_active_new
  ON tokens(user_id) WHERE revoked_at IS NULL AND legacy = 0;
