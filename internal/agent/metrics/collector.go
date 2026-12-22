// Package metrics 在节点上采集主机指标。
//
// 数据源全是 /proc，没有外部依赖。第一次调用没有 CPU 使用率——它要两次采样
// 差分，这是硬约束，不是 bug。缺值就让它缺着，不能用 0 填充：0% 的 CPU 和
// "还不知道" 是两回事。
package metrics

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"

	"paw/internal/proto"
)

// Collector 保存上一次的 CPU 采样，用来算差分。
type Collector struct {
	prev    cpuTimes
	prevSet bool
}

type cpuTimes struct {
	total float64
	idle  float64
}

// New 构造 Collector。
func New() *Collector { return &Collector{} }

// Collect 采一次，返回全部采样点。
func (c *Collector) Collect(ctx context.Context) ([]proto.MetricSample, error) {
	out := make([]proto.MetricSample, 0, 16)

	if v, ok := c.cpuUsage(); ok {
		out = append(out, proto.MetricSample{Metric: "cpu.usage", Value: v})
	}
	out = append(out, proto.MetricSample{Metric: "cpu.count", Value: float64(runtime.NumCPU())})

	out = append(out, loadAvg()...)
	out = append(out, memInfo()...)
	out = append(out, diskUsage()...)

	return out, nil
}

// cpuUsage 用两次 /proc/stat 采样算使用率。
//
// 第一次调用只记下基准，返回 ok=false——没有前值就算不出差值。
func (c *Collector) cpuUsage() (float64, bool) {
	cur, ok := readCPU()
	if !ok {
		return 0, false
	}
	if !c.prevSet {
		c.prev, c.prevSet = cur, true
		return 0, false
	}

	dTotal := cur.total - c.prev.total
	dIdle := cur.idle - c.prev.idle
	c.prev = cur

	if dTotal <= 0 {
		return 0, false
	}
	usage := (dTotal - dIdle) / dTotal * 100
	if usage < 0 {
		usage = 0
	}
	if usage > 100 {
		usage = 100
	}
	return usage, true
}

func readCPU() (cpuTimes, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}

	// 第一行形如：cpu  user nice system idle iowait irq softirq steal guest guest_nice
	line, _, _ := strings.Cut(string(b), "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return cpuTimes{}, false
	}

	var total float64
	for _, v := range f[1:] {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			continue
		}
		total += n
	}

	// idle 与 iowait 都算空闲。iowait 不算"在干活"，算进使用率会让磁盘慢的
	// 机器看起来 CPU 一直很忙。
	idle, _ := strconv.ParseFloat(f[4], 64)
	iowait := 0.0
	if len(f) > 5 {
		iowait, _ = strconv.ParseFloat(f[5], 64)
	}

	return cpuTimes{total: total, idle: idle + iowait}, true
}

func loadAvg() []proto.MetricSample {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return nil
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return nil
	}

	out := make([]proto.MetricSample, 0, 3)
	for i, name := range []string{"load1", "load5", "load15"} {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			continue
		}
		out = append(out, proto.MetricSample{Metric: name, Value: v})
	}
	return out
}

func memInfo() []proto.MetricSample {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return nil
	}

	vals := map[string]float64{}
	for _, line := range strings.Split(string(b), "\n") {
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseFloat(f[0], 64); err == nil {
			vals[k] = n * 1024 // /proc/meminfo 的单位是 kB
		}
	}

	var out []proto.MetricSample

	if total := vals["MemTotal"]; total > 0 {
		avail := vals["MemAvailable"]
		out = append(out,
			proto.MetricSample{Metric: "mem.available_bytes", Value: avail},
			proto.MetricSample{Metric: "mem.used_pct", Value: (total - avail) / total * 100},
		)
	}
	if st := vals["SwapTotal"]; st > 0 {
		out = append(out, proto.MetricSample{
			Metric: "swap.used_pct",
			Value:  (st - vals["SwapFree"]) / st * 100,
		})
	}
	return out
}
