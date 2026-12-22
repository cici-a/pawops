package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"paw/internal/core/enroll"
	"paw/internal/core/metricstore"
	"paw/internal/core/store"
	"paw/internal/proto"
)

type rig struct {
	store  *store.Store
	issuer *enroll.Issuer
	srv    *Server
	http   *httptest.Server
}

func newRig(t *testing.T) *rig {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	iss, err := enroll.New(st)
	if err != nil {
		t.Fatalf("enroll.New 失败: %v", err)
	}

	srv, err := New(Config{Store: st, Enroll: iss, Metrics: metricstore.New(st), PollWait: 2 * time.Second, Heartbeat: time.Second})
	if err != nil {
		t.Fatalf("transport.New 失败: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &rig{store: st, issuer: iss, srv: srv, http: ts}
}

// enrollAgent 走一遍真实注册流程，返回长期 secret。
func (r *rig) enrollAgent(t *testing.T, machineID, platform string, caps []string) string {
	t.Helper()

	issued, err := r.issuer.Issue(context.Background(), "", enroll.DefaultTTL)
	if err != nil {
		t.Fatalf("Issue 失败: %v", err)
	}

	code, body := r.post(t, proto.PathEnroll, "", proto.EnrollRequest{
		EnrollToken:  issued.Plain,
		MachineID:    machineID,
		Platform:     platform,
		AgentVersion: "test",
		Capabilities: caps,
	})
	if code != http.StatusOK {
		t.Fatalf("注册失败: %d %s", code, body)
	}

	var resp proto.EnrollResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("注册响应不是合法 JSON: %v", err)
	}
	if resp.Secret == "" {
		t.Fatal("注册没返回 secret")
	}
	return resp.Secret
}

func (r *rig) post(t *testing.T, path, secret string, in any) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(in)
	return r.do(t, http.MethodPost, path, secret, b)
}

func (r *rig) do(t *testing.T, method, path, secret string, body []byte) (int, []byte) {
	t.Helper()

	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	} else {
		rdr = bytes.NewReader(nil)
	}

	req, err := http.NewRequest(method, r.http.URL+path, rdr)
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

// ── 注册 ──────────────────────────────────

func TestEnrollSucceedsOnce(t *testing.T) {
	r := newRig(t)

	issued, err := r.issuer.Issue(context.Background(), "", time.Minute)
	if err != nil {
		t.Fatalf("Issue 失败: %v", err)
	}

	req := proto.EnrollRequest{
		EnrollToken: issued.Plain, MachineID: "10.0.0.1",
		Platform: "linux/amd64", AgentVersion: "test",
	}

	code, body := r.post(t, proto.PathEnroll, "", req)
	if code != http.StatusOK {
		t.Fatalf("首次注册应当成功: %d %s", code, body)
	}

	// 同一个凭据第二次用必须失败——一次性就是一次性。
	code, _ = r.post(t, proto.PathEnroll, "", req)
	if code != http.StatusUnauthorized {
		t.Errorf("重复使用凭据应当 401，实际 %d", code)
	}
}

func TestEnrollRejectsMachineMismatch(t *testing.T) {
	r := newRig(t)

	issued, _ := r.issuer.Issue(context.Background(), "10.0.0.1", time.Minute)

	code, _ := r.post(t, proto.PathEnroll, "", proto.EnrollRequest{
		EnrollToken: issued.Plain, MachineID: "10.0.0.2", Platform: "linux/amd64",
	})
	if code != http.StatusUnauthorized {
		t.Errorf("绑定不符应当 401，实际 %d", code)
	}
}

func TestEnrollRequiresMachineID(t *testing.T) {
	r := newRig(t)

	issued, _ := r.issuer.Issue(context.Background(), "", time.Minute)

	code, _ := r.post(t, proto.PathEnroll, "", proto.EnrollRequest{
		EnrollToken: issued.Plain, MachineID: "  ", Platform: "linux/amd64",
	})
	if code != http.StatusUnauthorized {
		t.Errorf("没有 machineId 应当 401，实际 %d", code)
	}
}

func TestEnrollDeclaredIDIsRecorded(t *testing.T) {
	r := newRig(t)

	issued, _ := r.issuer.Issue(context.Background(), "10.0.0.9", time.Minute)
	code, body := r.post(t, proto.PathEnroll, "", proto.EnrollRequest{
		EnrollToken: issued.Plain, MachineID: "10.0.0.9", Platform: "linux/arm64",
	})
	if code != http.StatusOK {
		t.Fatalf("注册失败: %d %s", code, body)
	}

	m, ok, err := r.store.MachineByID(context.Background(), "10.0.0.9")
	if err != nil || !ok {
		t.Fatalf("机器没登记: ok=%v err=%v", ok, err)
	}
	if m.IDSource != "declared" {
		t.Errorf("下载时指定了 machineId，来源应当是 declared，实际 %q", m.IDSource)
	}
}

func TestEnrollSelfReportedID(t *testing.T) {
	r := newRig(t)
	r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})

	m, ok, err := r.store.MachineByID(context.Background(), "host-a")
	if err != nil || !ok {
		t.Fatalf("机器没登记: ok=%v err=%v", ok, err)
	}
	if m.IDSource != "self" {
		t.Errorf("没绑定 machineId 时来源应当是 self，实际 %q", m.IDSource)
	}
}

// ── 认证 ──────────────────────────────────

func TestPollRequiresSecret(t *testing.T) {
	r := newRig(t)

	code, _ := r.do(t, http.MethodGet, proto.PathPoll+"?wait=100ms", "", nil)
	if code != http.StatusUnauthorized {
		t.Errorf("没有 secret 应当 401，实际 %d", code)
	}
}

func TestPollRejectsWrongMachineHeader(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", nil)

	req, _ := http.NewRequest(http.MethodGet, r.http.URL+proto.PathPoll+"?wait=100ms", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Machine-Id", "host-b") // 冒充别机

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("冒用别机身份应当 401，实际 %d", resp.StatusCode)
	}
}

// ── 心跳与白名单 ──────────────────────────

func TestHeartbeatDeliversWhitelistOnlyWhenBehind(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})

	// 模拟管理端下发了白名单。
	if _, err := r.store.DB().Exec(`
		UPDATE machines
		SET whitelist = '{"read":["/var/log"],"write":[],"exec":[],"deny":["*.pem"],"scriptDir":"/opt/paw/scripts"}',
		    whitelist_version = 1
		WHERE machine_id = 'host-a'`); err != nil {
		t.Fatalf("写白名单失败: %v", err)
	}

	// 节点还没应用（applied=0），应当带回完整白名单。
	code, body := r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"fs"}, AppliedVersion: 0,
	})
	if code != http.StatusOK {
		t.Fatalf("心跳失败: %d %s", code, body)
	}

	var resp proto.HeartbeatResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("心跳响应不是合法 JSON: %v", err)
	}
	if resp.WhitelistVersion != 1 {
		t.Errorf("WhitelistVersion = %d, 期望 1", resp.WhitelistVersion)
	}
	if resp.Whitelist == nil {
		t.Fatal("节点落后时应当带回白名单")
	}
	if len(resp.Whitelist.Read) != 1 || resp.Whitelist.Read[0] != "/var/log" {
		t.Errorf("白名单内容不对: %+v", resp.Whitelist)
	}
	if len(resp.Whitelist.Deny) != 1 || resp.Whitelist.Deny[0] != "*.pem" {
		t.Errorf("硬拒规则没带上: %+v", resp.Whitelist)
	}

	// 节点应用后（applied=1），不该再推全量。
	//
	// 这里必须用新的变量接收：json.Unmarshal 不会把结构体里已有的指针字段
	// 清零，响应里没有 whitelist 时 resp.Whitelist 会保留上一轮的值——那会
	// 让测试"看到"一个其实没发过来的白名单。
	_, body = r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"fs"}, AppliedVersion: 1,
	})
	var second proto.HeartbeatResponse
	if err := json.Unmarshal(body, &second); err != nil {
		t.Fatalf("心跳响应不是合法 JSON: %v", err)
	}
	if second.Whitelist != nil {
		t.Error("节点已是最新时不该再推白名单——每 30 秒推一遍全量是纯浪费")
	}
}

func TestHeartbeatRecordsAppliedVersion(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", nil)
	if _, err := r.store.DB().Exec(`UPDATE machines SET whitelist_version = 3 WHERE machine_id = 'host-a'`); err != nil {
		t.Fatal(err)
	}

	r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "v2", Capabilities: []string{"fs"}, AppliedVersion: 3,
	})

	m, _, err := r.store.MachineByID(context.Background(), "host-a")
	if err != nil {
		t.Fatalf("读机器失败: %v", err)
	}
	if m.AppliedVersion != 3 {
		t.Errorf("AppliedVersion = %d, 期望 3", m.AppliedVersion)
	}
	if m.AgentVersion != "v2" {
		t.Errorf("AgentVersion = %q, 期望 v2", m.AgentVersion)
	}
}

// 恶意节点不能靠上报更大的 appliedVersion 让 CP 停止下发白名单。
func TestHeartbeatClampsAppliedVersionToWhitelistVersion(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", nil)
	if _, err := r.store.DB().Exec(`UPDATE machines SET whitelist_version = 2 WHERE machine_id = 'host-a'`); err != nil {
		t.Fatal(err)
	}

	r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "v2", Capabilities: []string{"fs"}, AppliedVersion: 99,
	})

	m, _, err := r.store.MachineByID(context.Background(), "host-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.AppliedVersion != 2 {
		t.Errorf("AppliedVersion 应被钳到 whitelist_version=2，实际 %d", m.AppliedVersion)
	}
}

// 未绑定凭据不能覆盖已有机器 secret（防止接管已有机器）。
func TestEnrollUnboundTokenCannotTakeOverExistingMachine(t *testing.T) {
	r := newRig(t)
	oldSecret := r.enrollAgent(t, "host-a", "linux/amd64", nil)

	issued, err := r.issuer.Issue(context.Background(), "", enroll.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	code, body := r.post(t, proto.PathEnroll, "", proto.EnrollRequest{
		EnrollToken: issued.Plain, MachineID: "host-a", Platform: "linux/amd64",
		AgentVersion: "attacker", Capabilities: []string{"fs"},
	})
	if code == http.StatusOK {
		t.Fatalf("未绑定凭据不该覆盖已有机器: %d %s", code, body)
	}
	// 原 secret 仍能认证心跳。
	code, _ = r.post(t, proto.PathHeartbeat, oldSecret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"fs"},
	})
	if code != http.StatusOK {
		t.Errorf("原 secret 应保持有效，实际心跳 %d", code)
	}
}

// 指标名/维度做字符集校验，避免恶意维度进入控制台页面。
func TestMetricsReportRejectsInvalidDim(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})

	code, _ := r.post(t, proto.PathMetrics, secret, proto.MetricsReport{
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Samples: []proto.MetricSample{
			{Metric: "cpu.usage", Dim: "\"><img src=x onerror=alert(1)>", Value: 1},
		},
	})
	if code != http.StatusBadRequest {
		t.Errorf("非法维度应当 400，实际 %d", code)
	}
}

// ── 任务往返 ──────────────────────────────

func TestRunAndPollRoundTrip(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})

	type runResult struct {
		v   any
		err error
	}
	done := make(chan runResult, 1)

	go func() {
		v, err := r.srv.Run(context.Background(), "host-a", "fs.read",
			[]byte(`{"machineId":"host-a","path":"/var/log/a.log"}`), 3*time.Second)
		done <- runResult{v, err}
	}()

	// 像真 agent 那样轮询直到拿到任务。
	var task proto.Task
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		code, body := r.do(t, http.MethodGet, proto.PathPoll+"?wait=500ms", secret, nil)
		if code == http.StatusNoContent {
			continue
		}
		if code != http.StatusOK {
			t.Fatalf("轮询失败: %d %s", code, body)
		}
		var pr proto.PollResponse
		if err := json.Unmarshal(body, &pr); err != nil {
			t.Fatalf("轮询响应不是合法 JSON: %v", err)
		}
		if pr.Task != nil {
			task = *pr.Task
			break
		}
	}
	if task.ID == "" {
		t.Fatal("没领到任务")
	}
	if task.Kind != "fs.read" {
		t.Errorf("Kind = %q, 期望 fs.read", task.Kind)
	}

	// 回报结果，带截断信息。
	code, body := r.post(t, proto.PathResult, secret, proto.ResultRequest{
		TaskID:     task.ID,
		State:      proto.TaskDone,
		Result:     json.RawMessage(`{"text":"hello"}`),
		Truncated:  true,
		NextCursor: "cur-1",
	})
	if code != http.StatusNoContent {
		t.Fatalf("回报失败: %d %s", code, body)
	}

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Run 应当成功: %v", got.err)
		}
		paged, ok := got.v.(interface {
			PageInfo() (string, bool)
		})
		if !ok {
			t.Fatalf("跨网络的结果必须实现 Paged，否则截断信息会在 dispatch 处丢失，实际 %T", got.v)
		}
		cur, trunc := paged.PageInfo()
		if !trunc || cur != "cur-1" {
			t.Errorf("截断信息没传回来: truncated=%v cursor=%q", trunc, cur)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run 没在超时前返回")
	}
}

func TestRunTimeoutReturnsPendingNotError(t *testing.T) {
	r := newRig(t)
	r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})

	// 没有 agent 来领任务，Run 应当在 deadline 后返回 Pending 而不是错误。
	v, err := r.srv.Run(context.Background(), "host-a", "fs.read", []byte(`{}`), 150*time.Millisecond)
	if err != nil {
		t.Fatalf("超时不该报错——节点可能已经执行了，报错会让用户重试: %v", err)
	}

	p, ok := v.(proto.Pending)
	if !ok {
		t.Fatalf("超时应当返回 proto.Pending，实际 %T", v)
	}
	if p.TaskID == "" || p.State != proto.TaskPending {
		t.Errorf("Pending 内容不对: %+v", p)
	}
}

func TestResultFromWrongMachineRejected(t *testing.T) {
	r := newRig(t)
	secretA := r.enrollAgent(t, "host-a", "linux/amd64", []string{"fs"})
	secretB := r.enrollAgent(t, "host-b", "linux/amd64", []string{"fs"})

	// 给 host-a 建一条任务
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.srv.Run(context.Background(), "host-a", "fs.read", []byte(`{}`), 500*time.Millisecond)
	}()

	// host-a 领任务
	var taskID string
	for i := 0; i < 100; i++ {
		code, body := r.do(t, http.MethodGet, proto.PathPoll+"?wait=100ms", secretA, nil)
		if code == http.StatusOK {
			var pr proto.PollResponse
			_ = json.Unmarshal(body, &pr)
			if pr.Task != nil {
				taskID = pr.Task.ID
				break
			}
		}
	}
	if taskID == "" {
		t.Fatal("没领到任务")
	}

	// host-b 用自己合法的 secret 回报 host-a 的任务：必须被拒，否则任何一台
	// 机都能改写别机的执行结果。
	code, _ := r.post(t, proto.PathResult, secretB, proto.ResultRequest{
		TaskID: taskID, State: proto.TaskDone,
	})
	if code != http.StatusNotFound {
		t.Errorf("冒用别机回报任务应当 404，实际 %d", code)
	}

	// host-a 自己回报应当成功
	code, _ = r.post(t, proto.PathResult, secretA, proto.ResultRequest{
		TaskID: taskID, State: proto.TaskDone,
	})
	if code != http.StatusNoContent {
		t.Errorf("本机回报自己的任务应当成功，实际 %d", code)
	}

	<-done
}

func TestResultRejectsBadState(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", nil)

	code, _ := r.post(t, proto.PathResult, secret, proto.ResultRequest{
		TaskID: "task_x", State: "whatever",
	})
	if code != http.StatusBadRequest {
		t.Errorf("非法 state 应当 400，实际 %d", code)
	}
}

// agent 上报定时任务：全量替换该机器的条目。
func TestCronReportReplacesEntries(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"cron"})

	report := proto.CronReport{
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Entries: []proto.CronEntry{
			{
				Source: "user_crontab", Schedule: "0 1 * * *",
				Command: "bash /a.sh p1", ScriptPath: "/a.sh", Args: "p1",
				Enabled: true, Raw: "0 1 * * * bash /a.sh p1", RawHash: "h1", LineNo: 1,
			},
			{
				Source: "user_crontab", Schedule: "0 2 * * *",
				Command: "bash /b.sh", Enabled: false,
				Raw: "#0 2 * * * bash /b.sh", RawHash: "h2", LineNo: 2,
			},
		},
	}

	code, body := r.post(t, proto.PathCron, secret, report)
	if code != http.StatusOK {
		t.Fatalf("上报失败: %d %s", code, body)
	}

	got, err := r.store.ListCronEntries(context.Background(), "host-a")
	if err != nil {
		t.Fatalf("读回失败: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("应当存 2 条，实际 %d", len(got))
	}
	if got[0].ScriptPath != "/a.sh" || got[0].Args != "p1" {
		t.Errorf("字段没存对: %+v", got[0])
	}

	// 第二次只报一条：旧的必须被替换掉。
	code, _ = r.post(t, proto.PathCron, secret, proto.CronReport{Entries: report.Entries[:1]})
	if code != http.StatusOK {
		t.Fatalf("第二次上报失败: %d", code)
	}
	got, _ = r.store.ListCronEntries(context.Background(), "host-a")
	if len(got) != 1 {
		t.Errorf("全量替换后应当只剩 1 条，实际 %d", len(got))
	}
}

func TestCronReportRequiresAuth(t *testing.T) {
	r := newRig(t)

	code, _ := r.post(t, proto.PathCron, "", proto.CronReport{})
	if code != http.StatusUnauthorized {
		t.Errorf("没有 secret 应当 401，实际 %d", code)
	}
}

func TestCronReportOnlyPost(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", nil)

	code, _ := r.do(t, http.MethodGet, proto.PathCron, secret, nil)
	if code != http.StatusMethodNotAllowed {
		t.Errorf("GET 应当 405，实际 %d", code)
	}
}

// agent 上报指标：写进 1 分钟桶。
func TestMetricsReportWritesSamples(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"metrics"})

	report := proto.MetricsReport{
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Samples: []proto.MetricSample{
			{Metric: "cpu.usage", Value: 42},
			{Metric: "disk.used_pct", Dim: "/data", Value: 86},
		},
	}

	code, body := r.post(t, proto.PathMetrics, secret, report)
	if code != http.StatusOK {
		t.Fatalf("上报失败: %d %s", code, body)
	}

	ms := metricstore.New(r.store)
	pts, err := ms.Query(context.Background(), "host-a", "cpu.usage", "",
		time.Now().Add(-time.Hour), time.Now().Add(time.Hour), metricstore.StepMinute)
	if err != nil {
		t.Fatalf("查回指标失败: %v", err)
	}
	if len(pts) != 1 || pts[0].Avg != 42 {
		t.Errorf("指标没写进去: %+v", pts)
	}
}

func TestMetricsReportRequiresAuth(t *testing.T) {
	r := newRig(t)

	code, _ := r.post(t, proto.PathMetrics, "", proto.MetricsReport{})
	if code != http.StatusUnauthorized {
		t.Errorf("没有 secret 应当 401，实际 %d", code)
	}
}
