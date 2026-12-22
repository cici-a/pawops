-- 数据库管理：数据源配置只存控制面（CP），密码加密存储，agent 永远拿不到。
--
-- database 列：MySQL/PG 为数据库名，Oracle 为 service name（SID 可通过 params 的 sid 指定）。
-- params 为 JSON 对象，保存方言特有选项（当前支持 Oracle 的 sid）。
CREATE TABLE IF NOT EXISTS datasources (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL UNIQUE,
  dialect         TEXT NOT NULL,              -- mysql / postgres / oracle
  host            TEXT NOT NULL,
  port            INTEGER NOT NULL,
  database        TEXT NOT NULL,
  username        TEXT NOT NULL,
  password_cipher TEXT NOT NULL,              -- AES-GCM 密文，格式 v1:<base64>
  tls_mode        TEXT NOT NULL DEFAULT 'disable',
  params          TEXT NOT NULL DEFAULT '{}', -- JSON object
  enabled         INTEGER NOT NULL DEFAULT 1,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_datasources_name ON datasources (name);
