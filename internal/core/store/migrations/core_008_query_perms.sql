-- core_008_query_perms.sql
--
-- 每台机器的"查询命令权限"：控制台主机详情里勾选的那组只读查询命令（df / ps /
-- cat ...）。MCP 允许执行的查询命令只来自这里。
--
-- 空字符串 = 从没配置过，按默认全勾处理；非空是 JSON 数组（可能是 "[]"，
-- 表示一个都不允许）。两种状态必须能区分，所以不能用 NULL 表示"空"。

ALTER TABLE machines ADD COLUMN query_perms TEXT NOT NULL DEFAULT '';
