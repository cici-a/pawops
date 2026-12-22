-- script_001_init.sql
--
-- 脚本表。一个脚本属于**一台**主机：machine_id NOT NULL + UNIQUE(machine_id, name)。
--
-- 为什么不是"一份脚本绑多台机"：脚本内容与目标机的路径、环境、依赖是绑死的。
-- 一份脚本跑在多台机上，要么得写死分支，要么某台机上就是错的。要做多机就在
-- 每台机上各建一条。
--
-- 不做版本体系：旧内容不可回溯，审计只记 sha256。运维脚本改一次就是新内容，
-- 真需要回溯从审计里查 sha256 再去节点上找——这比建一套版本表便宜得多。

CREATE TABLE IF NOT EXISTS scripts (
  id             TEXT PRIMARY KEY,
  machine_id     TEXT NOT NULL,
  name           TEXT NOT NULL,
  path           TEXT NOT NULL DEFAULT '',   -- 脚本在目标机上的部署路径（元数据）
  content        TEXT NOT NULL,
  sha256         TEXT NOT NULL,
  classification TEXT NOT NULL DEFAULT 'mutating', -- readonly / mutating
  origin         TEXT NOT NULL DEFAULT 'manual',   -- manual / cron
  description    TEXT NOT NULL DEFAULT '',
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL,
  UNIQUE(machine_id, name)
);

CREATE INDEX IF NOT EXISTS idx_scripts_machine ON scripts (machine_id);
