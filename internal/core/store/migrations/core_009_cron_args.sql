-- core_009_cron_args.sql
--
-- cron_entries 补一列：脚本的默认传参。
--
-- 解析在节点侧做（agent/cronop 用 cronparse），CP 只存结果。默认传参就是
-- crontab 里脚本名后面那串参数，控制台重跑时作为输入框的默认值。

ALTER TABLE cron_entries ADD COLUMN args TEXT NOT NULL DEFAULT '';
