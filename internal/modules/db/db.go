// Package db 把控制面"数据库管理"页的只读查询能力暴露成 MCP 工具。
//
// 三个工具都是只读、免审批：db.source.list（列数据源，不含密码）、db.query
// （执行只读 DQL）、db.explain（只读 EXPLAIN，Oracle 不支持）。数据源增删改、
// 测试连接只在控制台做，不暴露 MCP；本模块没有任何写数据库的工具。
//
// 查询由 internal/core/dbquery 执行：先过 sqlgate，再在只读事务中运行，限制
// 并发、超时、行数和结果字节数。数据库凭据只存 CP，agent 不参与。
package db

import (
	"context"
	"errors"

	"paw/internal/core/dbquery"
	"paw/internal/module"
)

// Name 同时是工具名前缀与模块名。
const Name = "db"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"source_list", "query", "explain"}

// Service 是控制台与 MCP 共用的数据库查询服务。
type Service interface {
	List(ctx context.Context) ([]dbquery.SourceView, error)
	Validate(ctx context.Context, sourceID, sqlText string, explain bool) error
	Query(ctx context.Context, sourceID, sqlText string) (dbquery.Result, error)
	Explain(ctx context.Context, sourceID, sqlText string) (dbquery.Result, error)
}

var svc Service

// Configure 注入数据库查询服务。WireRuntime 阶段调用。
func Configure(s Service) { svc = s }

var errNoService = errors.New("db 模块未配置数据库服务：cmd 启动时忘了调用 db.Configure")

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "db.source.list",
		Description: "列出控制面已配置的数据库数据源（名称、类型 mysql/postgres/oracle、主机、端口、库名/服务名、用户名、TLS、是否启用），不返回密码。只读，免审批；需要 token 勾选 db.source_list。",
		SubPerm:     "source_list",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkService,
	}, sourceList)

	module.AddTool(m, module.Tool{
		Name:        "db.query",
		Description: "对一个已配置的数据库数据源执行只读 DQL（SELECT / WITH ... SELECT / SHOW / DESC；MySQL 与 PostgreSQL 也支持 EXPLAIN，Oracle 不支持 EXPLAIN）。禁止多语句、DML、DDL、INTO OUTFILE、FOR UPDATE、危险函数与数据库包；执行走只读事务，最多返回 5000 行、4 MiB，超出显式 truncated=true，超时 30 秒。只读，免审批；需要 token 勾选 db.query。",
		SubPerm:     "query",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkQuery(false),
	}, query)

	module.AddTool(m, module.Tool{
		Name:        "db.explain",
		Description: "对一个已配置的数据库数据源执行只读 EXPLAIN（MySQL/PostgreSQL；Oracle 不支持，会被拒绝）。SQL 必须是 SELECT/WITH 只读查询；其余限制与 db.query 相同。只读，免审批；需要 token 勾选 db.explain。",
		SubPerm:     "explain",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkQuery(true),
	}, explain)

	module.Register(m)
}

// ── 入参出参 ──────────────────────────────

type SourceListIn struct{}

type SourceListOut struct {
	Sources []dbquery.SourceView `json:"sources"`
}

type QueryIn struct {
	SourceID string `json:"sourceId" jsonschema:"数据源 ID，先用 db.source.list 查"`
	SQL      string `json:"sql" jsonschema:"只读 SQL（DQL），不允许写操作或多语句"`
}

type ExplainIn struct {
	SourceID string `json:"sourceId" jsonschema:"数据源 ID，先用 db.source.list 查"`
	SQL      string `json:"sql" jsonschema:"要解释的只读 SELECT/WITH 查询"`
}

// ── 预检 ──────────────────────────────────

func checkService(_ context.Context, _ *module.Call, _ any) error {
	if svc == nil {
		return errNoService
	}
	return nil
}

func checkQuery(explain bool) func(context.Context, *module.Call, any) error {
	return func(ctx context.Context, _ *module.Call, in any) error {
		if svc == nil {
			return errNoService
		}
		var sourceID, sqlText string
		switch v := in.(type) {
		case QueryIn:
			sourceID, sqlText = v.SourceID, v.SQL
		case ExplainIn:
			sourceID, sqlText = v.SourceID, v.SQL
		default:
			return module.Deny(module.DenyWhitelist, "无法解析数据库查询入参", "未知入参类型")
		}
		if err := svc.Validate(ctx, sourceID, sqlText, explain); err != nil {
			layer := dbquery.LayerOf(err)
			if layer == "sql" || layer == "config" {
				return module.Deny(module.DenyWhitelist, err.Error(), "数据库查询预检失败: "+layer)
			}
			return err
		}
		return nil
	}
}

// ── 实现 ──────────────────────────────────

func sourceList(ctx context.Context, _ *module.Call, _ SourceListIn) (SourceListOut, error) {
	if svc == nil {
		return SourceListOut{}, errNoService
	}
	items, err := svc.List(ctx)
	if err != nil {
		return SourceListOut{}, err
	}
	return SourceListOut{Sources: items}, nil
}

func query(ctx context.Context, _ *module.Call, in QueryIn) (dbquery.Result, error) {
	if svc == nil {
		return dbquery.Result{}, errNoService
	}
	return svc.Query(ctx, in.SourceID, in.SQL)
}

func explain(ctx context.Context, _ *module.Call, in ExplainIn) (dbquery.Result, error) {
	if svc == nil {
		return dbquery.Result{}, errNoService
	}
	return svc.Explain(ctx, in.SourceID, in.SQL)
}
