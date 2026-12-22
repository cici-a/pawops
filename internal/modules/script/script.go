// Package script 是脚本管理（脚本页）。
//
// 工具：script.cron.list / script.cron.set_meta / script.cron.run，
// 数据源是 crontab 解析结果（cron_entries），不是 scripts 表。
//
// script.list / script.get（读旧 scripts 表）与更早的 script.put /
// script.adopt / script.delete / script.execute 已按用户要求删除；
// scripts 表与迁移保留，避免影响旧库回滚。
package script

import (
	"context"
	"embed"
	"errors"
	"time"

	"paw/internal/module"
)

// Name 同时是工具名前缀与 capability 名。
const Name = "script"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"cron_list", "cron_set_meta", "cron_run"}

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store 是脚本页（crontab 解析结果）的持久化接口，由 cmd 在启动时注入。
type Store interface {
	ListCronScripts(ctx context.Context, name, host string) ([]CronScript, error)
	CronScriptExists(ctx context.Context, machineID, scriptPath string) (bool, error)
	SetCronScriptMeta(ctx context.Context, machineID, scriptPath, description string) error
}

// Node 是节点调用接口，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

var (
	store Store
	node  Node
)

// Configure 注入依赖。cmd 启动时必须调用。
func Configure(s Store, n Node) {
	store = s
	node = n
}

var errNoStore = errors.New("script 模块未配置存储或节点：cmd 启动时忘了调用 all.Wire")

func init() {
	m := &module.Module{
		Name:       Name,
		Plane:      module.PlaneLocal,
		SubPerms:   SubPerms,
		Migrations: module.LoadMigrations(migrationFS, "migrations", Name),
	}

	module.AddTool(m, module.Tool{
		Name:        "script.cron.list",
		SubPerm:     "cron_list",
		Description: "列出脚本页的脚本（来自 crontab 解析）：脚本名称、机器(IP)、描述、脚本路径、日志路径、调度周期、默认传参。可按名称与主机模糊过滤，两个条件同时生效。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, cronList)

	module.AddTool(m, module.Tool{
		Name:        "script.cron.set_meta",
		SubPerm:     "cron_set_meta",
		Description: "更新脚本页上一条脚本的描述（人为描述，存 script_meta；空串表示清掉、回退到 crontab 标签注释）。需人工审批。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
	}, cronSetMeta)

	module.AddTool(m, module.Tool{
		Name:        "script.cron.run",
		SubPerm:     "cron_run",
		Description: "重跑脚本页上的一条脚本：节点上 cd 脚本目录，bash 脚本名 传参，输出追加到 ./log/脚本名_yyyymmdd.log。只允许跑该机 crontab 里解析出来的脚本。需人工审批。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
	}, cronRun)

	module.Register(m)
}
