// Package transport 是 CP 侧的 agent 通道：注册、长轮询、结果回报、心跳。
//
// 它同时实现 dispatch.TaskRunner：MCP 的 PlaneAgent 工具在这里落成一条任务、
// 等节点回结果，超时返回"已下发"而不是失败。
package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/enroll"
	"paw/internal/core/metricstore"
	"paw/internal/core/store"
	"paw/internal/proto"
)

// Config 是 transport 的依赖。
type Config struct {
	Store     *store.Store
	Enroll    *enroll.Issuer
	Metrics   *metricstore.MetricStore
	PollWait  time.Duration // 长轮询上限，默认 25s
	Heartbeat time.Duration // 只用于回给 agent，默认 30s
}

// Server 是 CP 侧的 agent 通道。
type Server struct {
	cfg     Config
	broker  *broker
	handler http.Handler
}

// New 构造 Server。
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("transport: 缺 Store")
	case cfg.Enroll == nil:
		return nil, errors.New("transport: 缺 Enroll")
	case cfg.Metrics == nil:
		return nil, errors.New("transport: 缺 Metrics")
	}
	if cfg.PollWait <= 0 || cfg.PollWait > 25*time.Second {
		cfg.PollWait = 25 * time.Second
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 30 * time.Second
	}

	s := &Server{cfg: cfg, broker: newBroker()}

	mux := http.NewServeMux()
	mux.HandleFunc(proto.PathEnroll, s.handleEnroll)
	mux.HandleFunc(proto.PathPoll, s.handlePoll)
	mux.HandleFunc(proto.PathResult, s.handleResult)
	mux.HandleFunc(proto.PathHeartbeat, s.handleHeartbeat)
	mux.HandleFunc(proto.PathCron, s.handleCron)
	mux.HandleFunc(proto.PathMetrics, s.handleMetrics)
	s.handler = mux

	return s, nil
}

// Handler 返回挂载用的 http.Handler。
func (s *Server) Handler() http.Handler { return s.handler }

// ── 端点 ──────────────────────────────────

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "只接受 POST")
		return
	}

	var req proto.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	got, err := s.cfg.Enroll.Redeem(r.Context(),
		req.EnrollToken, req.MachineID, req.Platform, req.AgentVersion, req.Capabilities)
	if err != nil {
		// 凭据类错误回 401，其余回 500。不区分"不存在/过期/用过"。
		if errors.Is(err, enroll.ErrMachineExists) {
			writeError(w, http.StatusConflict, "machineId 已存在，未绑定凭据不能覆盖已有机器")
			return
		}
		if errors.Is(err, enroll.ErrInvalidToken) ||
			errors.Is(err, enroll.ErrMachineMismatch) ||
			errors.Is(err, enroll.ErrMissingMachineID) {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "注册失败")
		return
	}

	writeJSON(w, http.StatusOK, proto.EnrollResponse{
		MachineID:         got.MachineID,
		Secret:            got.Secret,
		HeartbeatInterval: s.cfg.Heartbeat.String(),
	})
}

func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	machineID, err := s.authAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "认证失败")
		return
	}

	wait := s.cfg.PollWait
	if v := r.URL.Query().Get("wait"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 && d <= s.cfg.PollWait {
			wait = d
		}
	}

	deadline := time.Now().Add(wait)
	signal := s.broker.taskSignal(machineID)

	for {
		task, ok, err := s.cfg.Store.ClaimTask(r.Context(), machineID, time.Now())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "领任务失败")
			return
		}
		if ok {
			writeJSON(w, http.StatusOK, proto.PollResponse{Task: &proto.Task{
				ID:         task.ID,
				Kind:       task.Kind,
				Payload:    task.Payload,
				DeadlineAt: task.DeadlineAt.UTC().Format(time.RFC3339Nano),
			}})
			return
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// 有任务落库时 Run 会立刻唤醒；5 秒兜底一次，避免信号丢了要等满整个
		// 轮询周期。没有兜底的话，一次漏信号就是一次 25 秒的空转。
		timer := time.NewTimer(minDuration(remaining, 5*time.Second))
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-signal:
			timer.Stop()
			signal = s.broker.taskSignal(machineID)
		case <-timer.C:
		}
	}
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request) {
	machineID, err := s.authAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "认证失败")
		return
	}

	var req proto.ResultRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if req.TaskID == "" {
		writeError(w, http.StatusBadRequest, "缺 taskId")
		return
	}
	if req.State != proto.TaskDone && req.State != proto.TaskFailed {
		writeError(w, http.StatusBadRequest, "state 只能是 done 或 failed")
		return
	}

	// 任务必须属于这台机器：否则任何一台机都能改写别机的任务结果。
	task, ok, err := s.cfg.Store.TaskByID(r.Context(), req.TaskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读任务失败")
		return
	}
	if !ok || task.MachineID != machineID {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}

	payload := req.Result
	if req.State == proto.TaskFailed {
		b, _ := json.Marshal(map[string]string{"error": req.Error})
		payload = b
	}

	if err := s.cfg.Store.FinishTask(r.Context(), req.TaskID, req.State, payload); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	s.broker.deliver(req.TaskID, req)
	w.WriteHeader(http.StatusNoContent)
}

// handleCron 收 agent 上报的定时任务清单，全量替换该机器的条目。
//
// 全量替换而不是增量合并：crontab 是一份整体文件，删掉一行就应当从结果里
// 消失。增量合并的话，被删掉的条目会永远留在库里，看起来像还在跑。
func (s *Server) handleCron(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "只接受 POST")
		return
	}

	machineID, err := s.authAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "认证失败")
		return
	}

	var report proto.CronReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	collectedAt := time.Now()
	if report.CollectedAt != "" {
		if t, err := time.Parse(time.RFC3339, report.CollectedAt); err == nil {
			collectedAt = t
		}
	}

	entries := make([]store.CronEntry, 0, len(report.Entries))
	for _, e := range report.Entries {
		entries = append(entries, store.CronEntry{
			MachineID:   machineID,
			Source:      e.Source,
			SourceFile:  e.SourceFile,
			RunAs:       e.RunAs,
			Schedule:    e.Schedule,
			Command:     e.Command,
			ScriptPath:  e.ScriptPath,
			LogPath:     e.LogPath,
			Args:        e.Args,
			Description: e.Description,
			Enabled:     e.Enabled,
			Raw:         e.Raw,
			RawHash:     e.RawHash,
			LineNo:      e.LineNo,
			Notes:       e.Notes,
		})
	}

	n, err := s.cfg.Store.ReplaceCronEntries(r.Context(), machineID, entries, collectedAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "存定时任务失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]int{"stored": n})
}

// handleMetrics 收 agent 上报的主机指标，写进 1 分钟桶。
//
// 与长轮询完全独立：指标丢了不影响任务下发，任务下发也不该等指标。
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "只接受 POST")
		return
	}

	machineID, err := s.authAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "认证失败")
		return
	}

	var report proto.MetricsReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	at := time.Now()
	if report.CollectedAt != "" {
		if t, err := time.Parse(time.RFC3339, report.CollectedAt); err == nil {
			if t.After(at.Add(5 * time.Minute)) {
				t = at
			}
			at = t
		}
	}

	samples := make([]metricstore.Sample, 0, len(report.Samples))
	for _, s := range report.Samples {
		if !validMetricName(s.Metric) {
			writeError(w, http.StatusBadRequest, "指标名不合法")
			return
		}
		if !validMetricDim(s.Dim) {
			writeError(w, http.StatusBadRequest, "指标维度不合法")
			return
		}
		samples = append(samples, metricstore.Sample{Metric: s.Metric, Dim: s.Dim, Value: s.Value})
	}

	if err := s.cfg.Metrics.Write(r.Context(), machineID, samples, at); err != nil {
		writeError(w, http.StatusInternalServerError, "存指标失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]int{"stored": len(samples)})
}

func validMetricName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validMetricDim(s string) bool {
	if len(s) > 512 || strings.ContainsAny(s, "<>\"'&") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	machineID, err := s.authAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "认证失败")
		return
	}

	var req proto.HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	m, ok, err := s.cfg.Store.TouchMachine(r.Context(),
		machineID, req.AgentVersion, req.Capabilities, req.AppliedVersion, req.HostIP, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "更新心跳失败")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "机器未注册")
		return
	}
	if req.Tags != nil {
		tags, terr := proto.NormalizeMachineTags(*req.Tags)
		if terr != nil {
			writeError(w, http.StatusBadRequest, terr.Error())
			return
		}
		if terr := s.cfg.Store.ReplaceMachineTags(r.Context(), machineID, tags); terr != nil {
			writeError(w, http.StatusInternalServerError, "更新主机标签失败")
			return
		}
	}

	resp := proto.HeartbeatResponse{WhitelistVersion: m.WhitelistVersion}

	// 只在节点落后时带完整白名单，正常心跳是空的——每 30 秒推一遍全量配置
	// 是纯浪费，也让"版本号"这个机制失去意义。
	if m.AppliedVersion < m.WhitelistVersion {
		resp.Whitelist = &proto.WhitelistEnvelope{
			Version: m.WhitelistVersion,
			Read:    m.Whitelist.Read,
			Write:   m.Whitelist.Write,
			Exec:    m.Whitelist.Exec,
			Deny:    m.Whitelist.Deny,
			Script:  m.Whitelist.ScriptDir,
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// ── agent 认证 ────────────────────────────

var errUnauthorized = errors.New("transport: agent 认证失败")

// authAgent 用 Bearer secret 换 machineId。
//
// X-Machine-Id 必须与 secret 对应的机器一致：只认 secret 不认头的话，一个
// 泄露的 secret 就能冒充任何机器；只认头不认 secret 就更不用说。
func (s *Server) authAgent(r *http.Request) (string, error) {
	const prefix = "Bearer "

	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return "", errUnauthorized
	}
	secret := strings.TrimSpace(strings.TrimPrefix(h, prefix))
	if secret == "" {
		return "", errUnauthorized
	}

	id, ok, err := s.cfg.Store.MachineIDBySecret(r.Context(), auth.Hash(secret))
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errUnauthorized
	}

	if claimed := strings.TrimSpace(r.Header.Get("X-Machine-Id")); claimed != "" && claimed != id {
		return "", errUnauthorized
	}

	return id, nil
}

// ── TaskRunner ────────────────────────────

// nodeResult 把节点回报的 JSON 和截断信息一起交给 dispatch。
//
// 它实现 module.Paged，所以 dispatch 能照常填 Result.Truncated——跨网络的
// 任务和本地调用在这一点上行为一致。
type nodeResult struct {
	raw        json.RawMessage
	truncated  bool
	nextCursor string
}

func (n nodeResult) PageInfo() (string, bool) { return n.nextCursor, n.truncated }

// MarshalJSON 让节点结果在序列化时还原成节点回传的原始 JSON。
//
// 不实现的话，nodeResult 的字段全是未导出的，json.Marshal 会得到 "{}"：每个
// PlaneAgent 工具的 Structured 变成空对象，Text 也变成 "{}"。数据没丢在传输
// 里，丢在了最后一步序列化上——而这种丢失不会报错，只会让所有节点工具返回
// 一个空壳。
func (n nodeResult) MarshalJSON() ([]byte, error) {
	if len(n.raw) == 0 {
		return []byte("null"), nil
	}
	return n.raw, nil
}

// Run 实现 dispatch.TaskRunner。
//
// 超时**不返回错误**：节点可能已经执行了，报失败会让用户以为没跑，然后重试。
// 返回 proto.Pending，调用方用 task.get 查真实结果。
func (s *Server) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	id, err := newTaskID()
	if err != nil {
		return nil, err
	}

	// 先注册 waiter 再建任务：反过来的话，agent 可能在 CreateTask 返回后、
	// 注册 waiter 前就领走并完成任务，结果永远送不到这里，调用方只会拿到 Pending。
	ch := s.broker.resultWaiter(id)
	defer s.broker.forgetResult(id)

	if err := s.cfg.Store.CreateTask(ctx, id, machineID, kind, payload, time.Now().Add(deadline)); err != nil {
		return nil, err
	}

	// 唤醒该机器的长轮询，不用等 5 秒兜底。
	s.broker.notifyTask(machineID)

	timer := time.NewTimer(deadline)
	defer timer.Stop()

	select {
	case res := <-ch:
		if res.State == proto.TaskFailed {
			return nil, fmt.Errorf("节点执行失败: %s", res.Error)
		}
		return nodeResult{raw: res.Result, truncated: res.Truncated, nextCursor: res.NextCursor}, nil
	case <-timer.C:
		return proto.Pending{TaskID: id, State: proto.TaskPending}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// StartJanitor 周期性把超时未结束的任务标成 expired。
//
// 不标的话，节点再也不回来时这些任务会一直是 running，调用方也永远等不到。
func (s *Server) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = s.cfg.Store.ExpireTasks(ctx, time.Now())
			}
		}
	}()
}

// ── broker ────────────────────────────────

// broker 负责两件事：把结果送回等待者，把"有新任务"通知长轮询。
//
// 有它才不用让每个 agent 每 300 毫秒查一次库——50 台机那样就是每秒 160 次
// 查询，纯粹的空转。
type broker struct {
	mu      sync.Mutex
	results map[string]chan proto.ResultRequest
	tasks   map[string]chan struct{}
}

func newBroker() *broker {
	return &broker{
		results: make(map[string]chan proto.ResultRequest),
		tasks:   make(map[string]chan struct{}),
	}
}

func (b *broker) resultWaiter(taskID string) <-chan proto.ResultRequest {
	ch := make(chan proto.ResultRequest, 1)
	b.mu.Lock()
	b.results[taskID] = ch
	b.mu.Unlock()
	return ch
}

func (b *broker) deliver(taskID string, r proto.ResultRequest) {
	b.mu.Lock()
	ch, ok := b.results[taskID]
	b.mu.Unlock()
	if !ok {
		return // 等的人已经走了（超时），结果仍在库里，靠 task.get 取
	}
	select {
	case ch <- r:
	default:
	}
}

func (b *broker) forgetResult(taskID string) {
	b.mu.Lock()
	delete(b.results, taskID)
	b.mu.Unlock()
}

func (b *broker) taskSignal(machineID string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()

	ch, ok := b.tasks[machineID]
	if !ok {
		ch = make(chan struct{}, 1)
		b.tasks[machineID] = ch
	}
	return ch
}

func (b *broker) notifyTask(machineID string) {
	b.mu.Lock()
	ch, ok := b.tasks[machineID]
	b.mu.Unlock()
	if !ok {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// ── 小工具 ────────────────────────────────

func newTaskID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("transport: 生成任务 id 失败: %w", err)
	}
	return "task_" + hex.EncodeToString(buf), nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
