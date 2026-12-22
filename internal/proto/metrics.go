package proto

// metrics 模块的上报格式。agent 每 30 秒采一次，批量提交。

// PathMetrics 是 agent 上报主机指标的端点。
const PathMetrics = "/v1/metrics"

// MetricSample 是一个采样点。
type MetricSample struct {
	Metric string  `json:"metric"`
	Dim    string  `json:"dim,omitempty"` // 磁盘用挂载点，网卡用接口名，标量留空
	Value  float64 `json:"value"`
}

// MetricsReport 是一次采集的全部采样点。
type MetricsReport struct {
	CollectedAt string         `json:"collectedAt"`
	Samples     []MetricSample `json:"samples"`
}
