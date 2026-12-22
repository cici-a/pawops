-- core_002_cron.sql
--
-- 定时任务采集结果。由 agent 上报、全量替换（每台机每次采集覆盖旧数据）。
--
-- UNIQUE(machine_id, source, run_as, raw_hash) 是幂等键：同一台机、同一个来源、
-- 同一个用户、同一行内容只存一条。raw_hash 用整行原文算，所以改了时间点或
-- 命令都会变成新条目——这是想要的，改过了就是另一条任务。

CREATE TABLE IF NOT EXISTS cron_entries (
  id           TEXT PRIMARY KEY,
  machine_id   TEXT NOT NULL,
  source       TEXT NOT NULL,                  -- user_crontab / etc_crontab / cron_d
  source_file  TEXT NOT NULL DEFAULT '',       -- cron_d 时是哪一份文件
  run_as       TEXT NOT NULL DEFAULT '',       -- 6 段格式的用户名；5 段为空
  schedule     TEXT NOT NULL,
  command      TEXT NOT NULL,
  script_path  TEXT NOT NULL DEFAULT '',       -- 静态定位到的脚本绝对路径，可能为空
  log_path     TEXT NOT NULL DEFAULT '',       -- 可能是日期模板，不保证可定位
  description  TEXT NOT NULL DEFAULT '',       -- 紧邻标签注释
  enabled      INTEGER NOT NULL,               -- 0 = 被注释掉的禁用任务
  raw          TEXT NOT NULL,                  -- 整行原文
  raw_hash     TEXT NOT NULL,
  line_no      INTEGER NOT NULL DEFAULT 0,
  notes        TEXT NOT NULL DEFAULT '[]',     -- JSON array
  collected_at TEXT NOT NULL,

  UNIQUE(machine_id, source, run_as, raw_hash)
);

CREATE INDEX IF NOT EXISTS idx_cron_entries_machine ON cron_entries (machine_id, enabled);
CREATE INDEX IF NOT EXISTS idx_cron_entries_script  ON cron_entries (machine_id, script_path);
