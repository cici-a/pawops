-- core_011_cron_source_unique.sql
--
-- cron_entries 的唯一键补上 source_file：不同 /etc/cron.d 文件里出现完全相同的
-- 命令行（相同 run_as 与 raw_hash）时，它们仍是两条独立任务，不能互相覆盖。
--
-- SQLite 不支持修改表约束，这里按标准做法重建表并搬迁数据。

CREATE TABLE cron_entries_new (
  id           TEXT PRIMARY KEY,
  machine_id   TEXT NOT NULL,
  source       TEXT NOT NULL,
  source_file  TEXT NOT NULL DEFAULT '',
  run_as       TEXT NOT NULL DEFAULT '',
  schedule     TEXT NOT NULL,
  command      TEXT NOT NULL,
  script_path  TEXT NOT NULL DEFAULT '',
  log_path     TEXT NOT NULL DEFAULT '',
  description  TEXT NOT NULL DEFAULT '',
  enabled      INTEGER NOT NULL,
  raw          TEXT NOT NULL,
  raw_hash     TEXT NOT NULL,
  line_no      INTEGER NOT NULL DEFAULT 0,
  notes        TEXT NOT NULL DEFAULT '[]',
  collected_at TEXT NOT NULL,
  args         TEXT NOT NULL DEFAULT '',

  UNIQUE(machine_id, source, source_file, run_as, raw_hash)
);

INSERT INTO cron_entries_new
  (id, machine_id, source, source_file, run_as, schedule, command,
   script_path, log_path, description, enabled, raw, raw_hash, line_no, notes, collected_at, args)
SELECT
   id, machine_id, source, source_file, run_as, schedule, command,
   script_path, log_path, description, enabled, raw, raw_hash, line_no, notes, collected_at, args
FROM cron_entries;

DROP TABLE cron_entries;
ALTER TABLE cron_entries_new RENAME TO cron_entries;

CREATE INDEX IF NOT EXISTS idx_cron_entries_machine ON cron_entries (machine_id, enabled);
CREATE INDEX IF NOT EXISTS idx_cron_entries_script  ON cron_entries (machine_id, script_path);
