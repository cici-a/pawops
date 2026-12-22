-- 主机标签（服务端权威数据）。目前由客户端容器探测通过心跳上报：
--   container.docker / container.k8s
-- detail 是 JSON 文本：版本、检查时间、失败原因等。
CREATE TABLE IF NOT EXISTS machine_tags (
  machine_id TEXT NOT NULL,
  tag        TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (machine_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_machine_tags_tag ON machine_tags (tag);
