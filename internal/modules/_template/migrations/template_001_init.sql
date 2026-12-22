-- template_001_init.sql
--
-- 模块自己的表放这里。三条约束：
--   1. 表名必须带模块名前缀（template_items），避免与其他模块冲突
--   2. 只写 CREATE / ALTER，不写 DROP —— 删除模块不自动删表，见 CONTRACT.md §10
--   3. 文件名为 <模块名>_<三位序号>_<描述>.sql，序号在模块内连续
--
-- 已执行的记录在 schema_migrations(module, filename, applied_at)。

CREATE TABLE IF NOT EXISTS template_items (
    id          TEXT PRIMARY KEY,
    machine_id  TEXT NOT NULL,
    content     TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_template_items_machine
    ON template_items (machine_id);
