-- core_010_script_meta.sql
--
-- 控制台对脚本的补充信息：描述（人为更新）。
--
-- 脚本本身来自 crontab 解析（cron_entries），不可改；能改的只有描述。
-- 按 (machine_id, script_path) 存，一条脚本一行；没有记录时用 crontab 里
-- 紧邻的标签注释当描述。

CREATE TABLE IF NOT EXISTS script_meta (
  machine_id  TEXT NOT NULL,
  script_path TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (machine_id, script_path)
);
