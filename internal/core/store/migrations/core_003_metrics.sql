-- core_003_metrics.sql
--
-- 主机指标。写入时按 1 分钟聚合，之后每小时把超过 7 天的 1 分钟桶滚成 5 分钟桶。
--
-- 主键里的 step 区分粒度（60 / 300）。dim 是维度：磁盘用挂载点，网卡用接口名，
-- 标量指标留空。把维度塞进 metric 名（如 disk.used_pct[/data]）也能跑，但那样
-- 没法按"所有磁盘"查，也看不出哪个是维度。

CREATE TABLE IF NOT EXISTS metrics (
  machine_id TEXT    NOT NULL,
  bucket_ts  INTEGER NOT NULL,          -- unix 秒，对齐到 step
  step       INTEGER NOT NULL,          -- 60 或 300
  metric     TEXT    NOT NULL,
  dim        TEXT    NOT NULL DEFAULT '',
  min        REAL    NOT NULL,
  max        REAL    NOT NULL,
  avg        REAL    NOT NULL,
  samples    INTEGER NOT NULL,
  PRIMARY KEY (machine_id, bucket_ts, step, metric, dim)
);

CREATE INDEX IF NOT EXISTS idx_metrics_lookup ON metrics (machine_id, metric, step, bucket_ts);
CREATE INDEX IF NOT EXISTS idx_metrics_metric ON metrics (metric, step, bucket_ts);
