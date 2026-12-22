package script

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"time"

	"paw/internal/cronparse"
	"paw/internal/module"
	"paw/internal/proto"
)

// 脚本页（控制台"脚本"视图）的三个功能：列表查询、改描述、重跑。
//
// 脚本来源是 crontab 解析（cron_entries），不是 scripts 表。重跑只允许跑
// crontab 里解析出来的路径，不能拿它当任意命令入口。

// CronListIn 是 script.cron.list 的入参。两个过滤条件都是模糊匹配，可组合。
type CronListIn struct {
	Name string `json:"name,omitempty" jsonschema:"脚本名称，模糊匹配"`
	Host string `json:"host,omitempty" jsonschema:"主机 IP 或 machineId，模糊匹配"`
}

// CronScript 是脚本页的一行。
type CronScript struct {
	MachineID   string `json:"machineId"`
	HostIP      string `json:"hostIp,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ScriptPath  string `json:"scriptPath"`
	LogPath     string `json:"logPath,omitempty"`
	Schedule    string `json:"schedule"`
	Args        string `json:"args,omitempty"`
}

// CronSetMetaIn 是 script.cron.set_meta 的入参。
type CronSetMetaIn struct {
	MachineID   string `json:"machineId" jsonschema:"目标机器的 machineId"`
	ScriptPath  string `json:"scriptPath" jsonschema:"脚本路径，来自 script.cron.list"`
	Description string `json:"description" jsonschema:"人为描述；空串表示清掉，回退到 crontab 标签注释"`
}

// CronSetMetaOut 是 script.cron.set_meta 的结果。
type CronSetMetaOut struct {
	MachineID   string `json:"machineId"`
	ScriptPath  string `json:"scriptPath"`
	Description string `json:"description"`
}

// CronRunIn 是 script.cron.run 的入参。
type CronRunIn struct {
	MachineID  string `json:"machineId" jsonschema:"目标机器的 machineId"`
	ScriptPath string `json:"scriptPath" jsonschema:"脚本路径，来自 script.cron.list"`
	Args       string `json:"args,omitempty" jsonschema:"这次重跑的传参，按空格切分；留空则不传参"`
}

const rerunDeadline = 10 * time.Second

func cronList(ctx context.Context, c *module.Call, in CronListIn) (module.Page[CronScript], error) {
	if store == nil {
		return module.Page[CronScript]{}, errNoStore
	}

	rows, err := store.ListCronScripts(ctx, in.Name, in.Host)
	if err != nil {
		return module.Page[CronScript]{}, err
	}
	if rows == nil {
		rows = []CronScript{}
	}
	return module.Page[CronScript]{Items: rows}, nil
}

func cronSetMeta(ctx context.Context, c *module.Call, in CronSetMetaIn) (CronSetMetaOut, error) {
	if store == nil {
		return CronSetMetaOut{}, errNoStore
	}

	id := strings.TrimSpace(in.MachineID)
	sp := strings.TrimSpace(in.ScriptPath)
	if id == "" || sp == "" {
		return CronSetMetaOut{}, errors.New("machineId 与 scriptPath 都不能为空")
	}

	exists, err := store.CronScriptExists(ctx, id, sp)
	if err != nil {
		return CronSetMetaOut{}, err
	}
	if !exists {
		return CronSetMetaOut{}, errors.New("这台机器的 crontab 里没有这条脚本: " + sp)
	}

	if err := store.SetCronScriptMeta(ctx, id, sp, in.Description); err != nil {
		return CronSetMetaOut{}, err
	}
	return CronSetMetaOut{MachineID: id, ScriptPath: sp, Description: in.Description}, nil
}

func cronRun(ctx context.Context, c *module.Call, in CronRunIn) (proto.ScriptRerunOut, error) {
	if store == nil || node == nil {
		return proto.ScriptRerunOut{}, errNoStore
	}

	id := strings.TrimSpace(in.MachineID)
	sp := strings.TrimSpace(in.ScriptPath)
	if id == "" || sp == "" {
		return proto.ScriptRerunOut{}, errors.New("machineId 与 scriptPath 都不能为空")
	}

	exists, err := store.CronScriptExists(ctx, id, sp)
	if err != nil {
		return proto.ScriptRerunOut{}, err
	}
	if !exists {
		return proto.ScriptRerunOut{}, errors.New("这台机器的 crontab 里没有这条脚本: " + sp)
	}

	args, err := cronparse.SplitArgs(in.Args)
	if err != nil {
		return proto.ScriptRerunOut{}, errors.New("参数格式错误: " + err.Error())
	}
	runAs := ""
	if ras, ok := store.(interface {
		CronScriptRunAs(ctx context.Context, machineID, scriptPath string) (string, error)
	}); ok {
		runAs, err = ras.CronScriptRunAs(ctx, id, sp)
		if err != nil {
			return proto.ScriptRerunOut{}, err
		}
	}
	payload, err := json.Marshal(proto.ScriptRerunIn{
		Dir:    path.Dir(sp),
		Script: path.Base(sp),
		Args:   args,
		RunAs:  runAs,
	})
	if err != nil {
		return proto.ScriptRerunOut{}, err
	}

	raw, err := node.Run(ctx, id, "script.rerun", payload, rerunDeadline)
	if err != nil {
		return proto.ScriptRerunOut{}, err
	}
	// 超时返回的是 proto.Pending 而不是错误。不判的话会解成零值——
	// "没启动"变成"启动成功但 PID 0"。
	if p, ok := raw.(proto.Pending); ok {
		return proto.ScriptRerunOut{}, errors.New("节点未在超时内响应（pending " + p.TaskID + "，离线？）")
	}

	b, err := json.Marshal(raw)
	if err != nil {
		return proto.ScriptRerunOut{}, err
	}
	var out proto.ScriptRerunOut
	if err := json.Unmarshal(b, &out); err != nil {
		return proto.ScriptRerunOut{}, err
	}
	return out, nil
}
