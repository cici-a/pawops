package web

import (
	"net/http"
	"strings"

	"paw/internal/core/fleet"
	"paw/internal/core/metricstore"
)

// 机队汇总监控：CPU / 内存 / 磁盘三个维度各出一份使用率排名。
// 编排在 internal/core/fleet，与 machine.fleet_summary MCP 工具共用。
//
// 磁盘取实时 df（与主机详情页一致）而不是 metrics 里的 disk.used_pct；
// CPU / 内存取 metrics 最新 1 分钟桶。没有采样的机器排在末尾、名次 0。

type fleetRankEntry = fleet.Entry
type fleetSummary = fleet.Summary

func (c *Console) handleFleetSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}

	ctx := r.Context()
	rows, err := c.st.ListMachineRows(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	machines := make([]fleet.Machine, 0, len(rows))
	for _, m := range rows {
		machines = append(machines, fleet.Machine{ID: m.ID, HostIP: m.HostIP, LastSeenAt: m.LastSeenAt})
	}

	var node fleet.Node
	if c.node != nil {
		node = c.node
	}
	excludeSystem := false
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("diskExcludeSystem"))) {
	case "1", "true":
		excludeSystem = true
	}
	summary, err := fleet.Build(ctx, machines, fleet.Options{
		Node:              node,
		Latest:            metricstore.New(c.st).Latest,
		DiskDeadline:      diskDeadline,
		Cache:             c.fleetCache,
		DiskExcludeSystem: excludeSystem,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读指标失败")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
