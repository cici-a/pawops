-- core_004_users.sql
--
-- 用户与权限上限。
--
-- tokens.scopes 那列暂时保留并继续双写：老版本二进制还能读它，等下一版再删。
-- 读路径一律走 token_scopes，不回落到 JSON 列——回落会让"迁移没跑"变成
-- "看起来正常，其实权限来源不一致"。

CREATE TABLE IF NOT EXISTS users (
  user_id     TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  disabled_at TEXT
);

CREATE TABLE IF NOT EXISTS user_scopes (
  user_id TEXT NOT NULL,
  scope   TEXT NOT NULL,
  PRIMARY KEY (user_id, scope),
  FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS token_scopes (
  token_id TEXT NOT NULL,
  scope    TEXT NOT NULL,
  PRIMARY KEY (token_id, scope),
  FOREIGN KEY (token_id) REFERENCES tokens(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_scopes_user ON user_scopes (user_id);
CREATE INDEX IF NOT EXISTS idx_token_scopes_token ON token_scopes (token_id);
