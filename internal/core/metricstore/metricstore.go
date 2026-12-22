// Package metricstore 存主机指标：1 分钟桶写入、5 分钟桶滚动、按时间窗查询。
//
// 为什么按桶存而不是存原始点：50 台机 30 秒一个点就是每秒 1.7 个点，一天 14 万
// 行；按分钟聚合后是一半，而且查询"过去 7 天的 CPU 曲线"不用在百万行里扫。
//
// 明确上限：这套 SQLite 方案够用到 500 台。超过就必须换时序库。
package metricstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"paw/internal/core/store"
)

const (
	// StepMinute 是 1 分钟桶。
	StepMinute = 60
	// StepFiveMinutes 是 5 分钟桶。
	StepFiveMinutes = 300

	// RetainMinute 是 1 分钟桶的保留期。
	RetainMinute = 7 * 24 * time.Hour
	// RetainFiveMinutes 是 5 分钟桶的保留期。
	RetainFiveMinutes = 90 * 24 * time.Hour
)

// Sample 是一个待写入的采样点。
type Sample struct {
	Metric string
	Dim    string
	Value  float64
}

// Point 是查询返回的一个桶。
type Point struct {
	Ts      int64   `json:"ts"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Avg     float64 `json:"avg"`
	Samples int     `json:"samples"`
}

// MetricStore 是 metrics 表的读写入口。
type MetricStore struct {
	st *store.Store
}

// New 构造 MetricStore。
func New(s *store.Store) *MetricStore { return &MetricStore{st: s} }

// Write 把一批采样点写进 1 分钟桶。
//
// 同一桶内多次写入做增量合并：min/max 取极值，avg 按样本数加权滚动。所以
// 30 秒采一次、一分钟两个点，最后得到的是这两个点的真实 min/max/avg。
func (m *MetricStore) Write(ctx context.Context, machineID string, samples []Sample, at time.Time) error {
	if machineID == "" {
		return fmt.Errorf("metricstore: machineID 不能为空")
	}
	if len(samples) == 0 {
		return nil
	}

	bucket := (at.Unix() / StepMinute) * StepMinute

	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("metricstore: 开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO metrics (machine_id, bucket_ts, step, metric, dim, min, max, avg, samples)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(machine_id, bucket_ts, step, metric, dim) DO UPDATE SET
			min     = MIN(metrics.min, excluded.min),
			max     = MAX(metrics.max, excluded.max),
			avg     = (metrics.avg * metrics.samples + excluded.avg) / (metrics.samples + 1),
			samples = metrics.samples + 1`)
	if err != nil {
		return fmt.Errorf("metricstore: 准备写入失败: %w", err)
	}
	defer stmt.Close()

	for _, s := range samples {
		if s.Metric == "" {
			continue
		}
		if _, err := stmt.ExecContext(ctx, machineID, bucket, StepMinute,
			s.Metric, s.Dim, s.Value, s.Value, s.Value); err != nil {
			return fmt.Errorf("metricstore: 写指标 %s 失败: %w", s.Metric, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("metricstore: 提交失败: %w", err)
	}
	return nil
}

// Query 按时间窗查一个指标。
//
// 时间窗超过保留期直接报错，不静默截断——静默截断会让人以为"这段时间没数据"，
// 其实是被砍掉了。
func (m *MetricStore) Query(ctx context.Context, machineID, metric, dim string, from, to time.Time, step int) ([]Point, error) {
	if machineID == "" || metric == "" {
		return nil, fmt.Errorf("metricstore: machineID 与 metric 都不能为空")
	}
	if step != StepMinute && step != StepFiveMinutes {
		return nil, fmt.Errorf("metricstore: step 只能是 %d 或 %d，收到 %d",
			StepMinute, StepFiveMinutes, step)
	}
	if !to.After(from) {
		return nil, fmt.Errorf("metricstore: to 必须晚于 from")
	}

	now := time.Now()
	retain := RetainMinute
	if step == StepFiveMinutes {
		retain = RetainFiveMinutes
	}
	if from.Before(now.Add(-retain)) {
		return nil, fmt.Errorf("metricstore: 时间窗超出保留期（step=%ds 最多保留 %s），最早只能查到 %s",
			step, retain, now.Add(-retain).UTC().Format(time.RFC3339))
	}

	q := `SELECT bucket_ts, min, max, avg, samples FROM metrics
		  WHERE machine_id = ? AND metric = ? AND step = ? AND bucket_ts >= ? AND bucket_ts <= ?`
	args := []any{machineID, metric, step, from.Unix(), to.Unix()}
	if dim != "" {
		q += ` AND dim = ?`
		args = append(args, dim)
	}
	q += ` ORDER BY bucket_ts`

	rows, err := m.st.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("metricstore: 查指标失败: %w", err)
	}
	defer rows.Close()

	var out []Point
	for rows.Next() {
		var p Point
		if err := rows.Scan(&p.Ts, &p.Min, &p.Max, &p.Avg, &p.Samples); err != nil {
			return nil, fmt.Errorf("metricstore: 读指标失败: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("metricstore: 读指标失败: %w", err)
	}
	return out, nil
}

// MachinePoint 是某台机某个指标的最新值。
type MachinePoint struct {
	MachineID string  `json:"machineId"`
	Dim       string  `json:"dim,omitempty"`
	Ts        int64   `json:"ts"`
	Value     float64 `json:"value"`
}

// Latest 取每个机器（与维度）上某指标的最新桶，用于 top 排序。
//
// 只取 1 分钟桶：5 分钟桶最多晚 7 天才有，拿它做"当前状态"是错的。
func (m *MetricStore) Latest(ctx context.Context, metric string) ([]MachinePoint, error) {
	if metric == "" {
		return nil, fmt.Errorf("metricstore: metric 不能为空")
	}

	rows, err := m.st.DB().QueryContext(ctx, `
		SELECT machine_id, dim, bucket_ts, avg
		FROM metrics m
		WHERE step = ? AND metric = ?
		  AND bucket_ts = (
			SELECT MAX(bucket_ts) FROM metrics
			WHERE machine_id = m.machine_id AND metric = m.metric AND dim = m.dim AND step = ?
		  )
		ORDER BY avg DESC`, StepMinute, metric, StepMinute)
	if err != nil {
		return nil, fmt.Errorf("metricstore: 取最新值失败: %w", err)
	}
	defer rows.Close()

	var out []MachinePoint
	for rows.Next() {
		var p MachinePoint
		if err := rows.Scan(&p.MachineID, &p.Dim, &p.Ts, &p.Value); err != nil {
			return nil, fmt.Errorf("metricstore: 读最新值失败: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("metricstore: 读最新值失败: %w", err)
	}
	return out, nil
}

// Rollup 把超过保留期的 1 分钟桶滚成 5 分钟桶，然后删掉这些 1 分钟桶。
//
// 滚完就删，所以"已滚过"不需要额外的标记——没删就是没滚。
func (m *MetricStore) Rollup(ctx context.Context, now time.Time) (int, error) {
	cutoff := (now.Add(-RetainMinute).Unix() / StepFiveMinutes) * StepFiveMinutes

	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("metricstore: 滚动开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// avg 按样本数加权，不能直接 AVG(avg)——那样一个只有 1 个点的桶会和
	// 一个满 5 个点的桶等权。
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO metrics (machine_id, bucket_ts, step, metric, dim, min, max, avg, samples)
		SELECT machine_id,
		       (bucket_ts / ?) * ?,
		       ?,
		       metric, dim,
		       MIN(min), MAX(max),
		       SUM(avg * samples) / SUM(samples),
		       SUM(samples)
		FROM metrics
		WHERE step = ? AND bucket_ts < ?
		GROUP BY machine_id, (bucket_ts / ?) * ?, metric, dim
		ON CONFLICT(machine_id, bucket_ts, step, metric, dim) DO UPDATE SET
			min     = MIN(metrics.min, excluded.min),
			max     = MAX(metrics.max, excluded.max),
			avg     = (metrics.avg * metrics.samples + excluded.avg * excluded.samples)
			          / (metrics.samples + excluded.samples),
			samples = metrics.samples + excluded.samples`,
		StepFiveMinutes, StepFiveMinutes, StepFiveMinutes,
		StepMinute, cutoff,
		StepFiveMinutes, StepFiveMinutes,
	); err != nil {
		return 0, fmt.Errorf("metricstore: 滚动失败: %w", err)
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM metrics WHERE step = ? AND bucket_ts < ?`,
		StepMinute, cutoff)
	if err != nil {
		return 0, fmt.Errorf("metricstore: 清理 1 分钟桶失败: %w", err)
	}
	n, _ := res.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("metricstore: 滚动提交失败: %w", err)
	}
	return int(n), nil
}

// Prune 删除超过 90 天的 5 分钟桶。
func (m *MetricStore) Prune(ctx context.Context, now time.Time) (int, error) {
	cutoff := now.Add(-RetainFiveMinutes).Unix()

	res, err := m.st.DB().ExecContext(ctx,
		`DELETE FROM metrics WHERE step = ? AND bucket_ts < ?`, StepFiveMinutes, cutoff)
	if err != nil {
		return 0, fmt.Errorf("metricstore: 清理过期指标失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Count 返回某台机的 1 分钟桶数量，供测试与自检使用。
func (m *MetricStore) Count(ctx context.Context, machineID string) (int, error) {
	var n int
	err := m.st.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM metrics WHERE machine_id = ? AND step = ?`,
		machineID, StepMinute).Scan(&n)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	return n, nil
}
