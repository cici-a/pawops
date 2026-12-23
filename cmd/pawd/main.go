// Command pawd 是装在每台被纳管主机上的 agent。
//
// 它只出站，不开任何入站端口；不判断权限（那是 CP 的事），只按 CP 下发的
// 白名单做二次校验。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"paw/internal/agent/beop"
	"paw/internal/agent/containerop"
	"paw/internal/agent/cronop"
	"paw/internal/agent/diskop"
	"paw/internal/agent/diskusage"
	"paw/internal/agent/execop"
	"paw/internal/agent/feop"
	"paw/internal/agent/fileop"
	"paw/internal/agent/fsop"
	agentmetrics "paw/internal/agent/metrics"
	"paw/internal/agent/poll"
	"paw/internal/agent/processop"
	"paw/internal/agent/procscan"
	"paw/internal/agent/rerunop"
	"paw/internal/agent/scriptop"
	"paw/internal/module"
	"paw/internal/proto"

	// 引入全部模块，触发它们的 init() 注册。
	_ "paw/internal/modules/all"
)

// Version 在构建时用 -ldflags 覆盖。
var Version = "0.1.0-dev"

func main() {
	configPath := flag.String("config", "/opt/paw/etc/agent.json", "状态文件路径")
	showVersion := flag.Bool("version", false, "打印版本后退出")
	flag.Parse()

	if *showVersion {
		fmt.Printf("pawd %s\n", Version)
		return
	}

	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "%s pawd: %s\n",
			time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
	}

	// 先读一遍状态文件拿功能开关。poll.New 会再读一次，重复读一个几百字节的
	// 文件不值得为它改 poll 的接口。
	st, err := poll.LoadState(*configPath)
	if err != nil {
		logf("读状态文件失败: %v", err)
		os.Exit(1)
	}
	features := st.Features

	hs := handlers(features, *configPath)
	caps := agentCapabilities(hs)
	agent, err := poll.New(poll.Config{
		StatePath:    *configPath,
		AgentVersion: Version,
		Capabilities: caps,
		Handlers:     hs,
		Logf:         logf,
	})
	if err != nil {
		logf("启动失败: %v", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 定时任务采集：注册完成后立刻采一次，之后每 6 小时一次。
	// 只在 feature 里开了 cron 才启动。
	if featureOn(features, "cron") {
		go collectCronLoop(ctx, agent, logf)
	}
	if featureOn(features, "metrics") {
		go collectMetricsLoop(ctx, agent, logf)
	}
	if featureOn(features, "container") {
		go collectContainerLoop(ctx, agent, logf)
	} else {
		go clearContainerTags(ctx, agent)
	}

	logf("启动，版本 %s，能力 %v", Version, caps)
	if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
		logf("退出: %v", err)
		os.Exit(1)
	}
	logf("已停止")
}

// agentCapabilities 返回这台 agent 实际能执行的任务类别。
//
// 从 handler 表反推，而不是从 module.All() 取：script / file 在 CP 侧是
// PlaneLocal（会话与校验都在 CP 上算），但它们的任务仍要节点执行，节点就
// 必须上报对应能力，否则 CP 的能力闸门会把它们全拒掉。以"有没有 handler"
// 为准，报的就是真能干的。
func agentCapabilities(h map[string]poll.Handler) []string {
	set := map[string]bool{}
	for kind := range h {
		if i := strings.IndexByte(kind, '.'); i > 0 {
			set[kind[:i]] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// handlers 返回任务类型到执行函数的映射。
//
// 白名单由 agent 在每次执行时传进来，这里不缓存——心跳更新白名单后，下一次
// 任务就该按新规则判定。
func handlers(features map[string]bool, statePath string) map[string]poll.Handler {
	du := diskusage.NewManager()
	all := map[string]poll.Handler{
		"fs.stat":  bind((*fsop.Ops).Stat),
		"fs.list":  bind((*fsop.Ops).List),
		"fs.read":  bind((*fsop.Ops).Read),
		"fs.range": bind((*fsop.Ops).Range),
		"fs.tail":  bind((*fsop.Ops).Tail),
		"fs.grep":  bind((*fsop.Ops).Grep),

		// 控制台磁盘区块要的 df 快照。不走白名单：df 不带路径参数，读的是
		// 挂载表本身，比任何一条 paths.read 都粗不了多少。
		"fs.df": func(ctx context.Context, _ module.Whitelist, _ json.RawMessage) (any, error) {
			return diskop.Df(ctx)
		},

		// 控制台主机详情页手动触发的磁盘容量分析。异步执行，结果只留内存。
		"diskusage.scan.start": func(_ context.Context, _ module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.DiskUsageStartIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
			}
			return du.Start(in.MountPoint)
		},
		"diskusage.scan.status": func(_ context.Context, _ module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.DiskUsageStatusIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
			}
			return du.Status(in.JobID), nil
		},

		// 进程解析采集：读取 /proc 做 1 秒 CPU 采样，返回 TOP 列表与详情。
		// 能力名由前缀自动归为 procscan。
		"procscan.snapshot": func(ctx context.Context, _ module.Whitelist, _ json.RawMessage) (any, error) {
			return procscan.Snapshot(ctx)
		},

		"exec.run": bindExec((*execop.Ops).Run),

		// 控制台脚本列表上的"运行"：重跑 crontab 里的脚本。不走白名单——
		// 这是管理员在控制台上点的，脚本路径来自解析结果，不是调用方随便给的。
		"script.rerun": func(ctx context.Context, _ module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.ScriptRerunIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
			}
			return rerunop.Run(in)
		},

		"script.put":     bindScript((*scriptop.Ops).Put),
		"script.execute": bindScript((*scriptop.Ops).Execute),
		"script.read":    bindScript((*scriptop.Ops).Read),

		// "上传下载"：控制台与 MCP 工具（file.*）共用这套 handler；节点侧仍按
		// 读写白名单二次校验（guard）。能力名取前缀 file。
		"file.probe":         bindFile((*fileop.Ops).Probe),
		"file.stat":          bindFile((*fileop.Ops).Stat),
		"file.read":          bindFile((*fileop.Ops).Read),
		"file.upload.open":   bindFile((*fileop.Ops).Open),
		"file.upload.chunk":  bindFile((*fileop.Ops).Chunk),
		"file.upload.commit": bindFile((*fileop.Ops).Commit),
		"file.upload.abort":  bindFile((*fileop.Ops).Abort),
		"file.backups":       bindFile((*fileop.Ops).Backups),
		"file.restore":       bindFile((*fileop.Ops).Restore),

		// 历史副本保留数量：读这台主机 agent.json 里的 fileBackupKeep（默认 5）。
		// 每次调用现读文件，改完不用重启 pawd。目前没有写回 agent.json 的通道，
		// 控制台的设置接口是只读的。
		"file.settings.get": func(_ context.Context, _ module.Whitelist, _ json.RawMessage) (any, error) {
			st, err := poll.LoadState(statePath)
			if err != nil {
				return nil, fmt.Errorf("读 agent 配置失败: %w", err)
			}
			return proto.FileSettingsOut{Keep: fileop.NormalizeKeep(st.FileBackupKeep)}, nil
		},

		// 前端包上线：zip 校验、备份、切换、回退，以及保存在 agent.json 的
		// 保留数量与目标配置清单。能力名取前缀 fe。
		"fe.state":         bindFe(statePath, (*feop.Ops).State),
		"fe.upload.open":   bindFe(statePath, (*feop.Ops).UploadOpen),
		"fe.upload.chunk":  bindFe(statePath, (*feop.Ops).UploadChunk),
		"fe.upload.abort":  bindFe(statePath, (*feop.Ops).UploadAbort),
		"fe.deploy":        bindFe(statePath, (*feop.Ops).Deploy),
		"fe.rollback":      bindFe(statePath, (*feop.Ops).Rollback),
		"fe.settings.get":  bindFe(statePath, (*feop.Ops).SettingsGet),
		"fe.settings.set":  bindFe(statePath, (*feop.Ops).SettingsSet),
		"fe.config.list":   bindFe(statePath, (*feop.Ops).ConfigList),
		"fe.config.put":    bindFe(statePath, (*feop.Ops).ConfigPut),
		"fe.config.delete": bindFe(statePath, (*feop.Ops).ConfigDelete),

		// 后端上线：目录模式复用 feop 引擎，但读写 beDirConfigs / beDirBackupKeep。
		"be.dir.state":         bindBeDir(statePath, (*feop.Ops).State),
		"be.dir.upload.open":   bindBeDir(statePath, (*feop.Ops).UploadOpen),
		"be.dir.upload.chunk":  bindBeDir(statePath, (*feop.Ops).UploadChunk),
		"be.dir.upload.abort":  bindBeDir(statePath, (*feop.Ops).UploadAbort),
		"be.dir.deploy":        bindBeDir(statePath, (*feop.Ops).Deploy),
		"be.dir.rollback":      bindBeDir(statePath, (*feop.Ops).Rollback),
		"be.dir.settings.get":  bindBeDir(statePath, (*feop.Ops).SettingsGet),
		"be.dir.settings.set":  bindBeDir(statePath, (*feop.Ops).SettingsSet),
		"be.dir.config.list":   bindBeDir(statePath, (*feop.Ops).ConfigList),
		"be.dir.config.put":    bindBeDir(statePath, (*feop.Ops).ConfigPut),
		"be.dir.config.delete": bindBeDir(statePath, (*feop.Ops).ConfigDelete),

		// 容器管理：只读查询。参数由 containerop 用 containercmd 白名单二次校验，
		// 不走 exec 白名单，也不接收命令字符串。
		"container.docker.query": func(ctx context.Context, _ module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.ContainerDockerQueryIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
			}
			return containerop.DockerQuery(ctx, in)
		},
		"container.k8s.query": func(ctx context.Context, _ module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.ContainerK8sQueryIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
			}
			return containerop.K8sQuery(ctx, in)
		},

		// 后端上线：单文件模式。
		"be.file.state":         bindBeFile(statePath, (*beop.Ops).State),
		"be.file.upload.open":   bindBeFile(statePath, (*beop.Ops).UploadOpen),
		"be.file.upload.chunk":  bindBeFile(statePath, (*beop.Ops).UploadChunk),
		"be.file.upload.abort":  bindBeFile(statePath, (*beop.Ops).UploadAbort),
		"be.file.deploy":        bindBeFile(statePath, (*beop.Ops).Deploy),
		"be.file.rollback":      bindBeFile(statePath, (*beop.Ops).Rollback),
		"be.file.settings.get":  bindBeFile(statePath, (*beop.Ops).SettingsGet),
		"be.file.settings.set":  bindBeFile(statePath, (*beop.Ops).SettingsSet),
		"be.file.config.list":   bindBeFile(statePath, (*beop.Ops).ConfigList),
		"be.file.config.put":    bindBeFile(statePath, (*beop.Ops).ConfigPut),
		"be.file.config.delete": bindBeFile(statePath, (*beop.Ops).ConfigDelete),

		// 进程管理：配置清单在 agent.json 的 processConfigs；脚本是目标目录下
		// 相对路径，启动/停止成功后自动写入配置清单。能力名取前缀 process。
		"process.config.list":   bindProcess(statePath, (*processop.Ops).ConfigList),
		"process.config.put":    bindProcess(statePath, (*processop.Ops).ConfigPut),
		"process.config.delete": bindProcess(statePath, (*processop.Ops).ConfigDelete),
		"process.start":         bindProcess(statePath, (*processop.Ops).Start),
		"process.stop":          bindProcess(statePath, (*processop.Ops).Stop),
	}

	// 按模块名过滤：任务类型形如 "fs.read"，点号前就是模块名。
	out := make(map[string]poll.Handler, len(all))
	for kind, h := range all {
		mod, _, _ := strings.Cut(kind, ".")
		if featureOn(features, mod) {
			out[kind] = h
		}
	}
	return out
}

// featureOn 判断模块是否启用。没列出就是启用，与 CP 侧同一套规则。
func featureOn(features map[string]bool, name string) bool {
	v, ok := features[name]
	if !ok {
		return true
	}
	return v
}

// bind 把"解码载荷 + 用当前白名单构造 Ops + 调用"这套样板收成一行。
func bind[In any, Out any](f func(*fsop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(fsop.New(w), ctx, in)
	}
}

// collectContainerLoop 定时探测 Docker/Kubernetes 并更新服务端标签。
// 默认每 5 分钟一次；启动后先探测一次，失败或权限不足时上报空标签清除旧标签。
func collectContainerLoop(ctx context.Context, a *poll.Agent, logf func(string, ...any)) {
	select {
	case <-a.Ready():
	case <-ctx.Done():
		return
	}
	run := func() {
		results := containerop.Probe(ctx)
		a.SetTags(containerop.Tags(results))
		for _, r := range results {
			if r.OK {
				logf("容器探测：%s 正常（%s）", r.Tag, r.Version)
			} else {
				logf("容器探测：%s 未打标签（%s）", r.Tag, r.Error)
			}
		}
	}
	run()
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// clearContainerTags 在容器功能关闭时显式上报空标签，清掉服务端可能残留的旧标签。
func clearContainerTags(ctx context.Context, a *poll.Agent) {
	select {
	case <-a.Ready():
		a.SetTags([]proto.MachineTag{})
	case <-ctx.Done():
	}
}

// collectCronLoop 定期采集并上报定时任务。
//
// 先等 Ready：注册之前还没有 secret，第一个请求会被 CP 判 401。
func collectCronLoop(ctx context.Context, a *poll.Agent, logf func(string, ...any)) {
	select {
	case <-a.Ready():
	case <-ctx.Done():
		return
	}

	run := func() {
		report, err := cronop.Collect(ctx)
		if err != nil {
			logf("采集定时任务失败: %v", err)
			return
		}
		if err := a.Post(ctx, proto.PathCron, report); err != nil {
			// 失败只记日志，不重试堆积：下个周期会重新采一遍全量。
			logf("上报定时任务失败: %v", err)
			return
		}
		logf("已上报 %d 条定时任务", len(report.Entries))
	}

	run()

	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// collectMetricsLoop 每 30 秒采一次指标并上报。
//
// 第一次采样没有 CPU 使用率（要两次差分），这是硬约束——缺值就缺着，
// 不能用 0 填充。
func collectMetricsLoop(ctx context.Context, a *poll.Agent, logf func(string, ...any)) {
	select {
	case <-a.Ready():
	case <-ctx.Done():
		return
	}

	col := agentmetrics.New()

	run := func() {
		samples, err := col.Collect(ctx)
		if err != nil {
			logf("采集指标失败: %v", err)
			return
		}
		if len(samples) == 0 {
			return
		}
		report := proto.MetricsReport{
			CollectedAt: time.Now().UTC().Format(time.RFC3339),
			Samples:     samples,
		}
		if err := a.Post(ctx, proto.PathMetrics, report); err != nil {
			// 失败只记日志不重试堆积：下一个 30 秒会重新采。
			logf("上报指标失败: %v", err)
		}
	}

	run()

	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// bindExec 与 bind 同形，Ops 类型换成 execop.Ops。
func bindExec[In any, Out any](f func(*execop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(execop.New(w), ctx, in)
	}
}

// bindFile 与 bind 同形，Ops 类型换成 fileop.Ops。
func bindFile[In any, Out any](f func(*fileop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(fileop.New(w), ctx, in)
	}
}

// bindFe 与 bind 同形，Ops 类型换成 feop.Ops；它还需要 agent.json 路径读写配置。
func bindFe[In any, Out any](statePath string, f func(*feop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(feop.New(w, statePath), ctx, in)
	}
}

// bindBeDir 与 bindFe 同形，但构造后端上线目录模式的 Ops。
func bindBeDir[In any, Out any](statePath string, f func(*feop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(feop.NewBeDir(w, statePath), ctx, in)
	}
}

// bindBeFile 与 bind 同形，Ops 类型换成 beop.Ops。
func bindBeFile[In any, Out any](statePath string, f func(*beop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(beop.New(w, statePath), ctx, in)
	}
}

// bindProcess 与 bindBeFile 同形，Ops 类型换成 processop.Ops。
func bindProcess[In any, Out any](statePath string, f func(*processop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(processop.New(w, statePath), ctx, in)
	}
}

// bindScript 与 bind 同形，Ops 类型换成 scriptop.Ops。
func bindScript[In any, Out any](f func(*scriptop.Ops, context.Context, In) (Out, error)) poll.Handler {
	return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("任务载荷不是合法 JSON: %w", err)
		}
		return f(scriptop.New(w), ctx, in)
	}
}
