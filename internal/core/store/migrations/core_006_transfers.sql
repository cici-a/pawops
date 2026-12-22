-- core_006_transfers.sql
--
-- 原 transfer_sessions 表随 transfer 模块一并删除（2026-12-16，用户要求删除
-- 文件传输里除 file.* 之外的 MCP 工具、收缩权限）。保留这条空迁移占位，只是
-- 为了让 core 迁移序号从 001 连续（LoadMigrations 会校验不跳号）；新库不再建
-- transfer_sessions，老库的残留表与迁移记录另行清理。

SELECT 1;
