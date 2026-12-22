package processctl

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/proto"
)

type fakeNode struct {
	mu           sync.Mutex
	calls        []string
	payload      map[string]json.RawMessage
	payloadByKey map[string]json.RawMessage
	res          map[string]any
	resByMachine map[string]map[string]any
	errs         map[string]error
	errByKey     map[string]error
	deadline     time.Duration
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, kind)
	f.deadline = deadline
	if f.payload == nil {
		f.payload = map[string]json.RawMessage{}
	}
	if f.payloadByKey == nil {
		f.payloadByKey = map[string]json.RawMessage{}
	}
	f.payload[kind] = append(json.RawMessage(nil), payload...)
	f.payloadByKey[machineID+"|"+kind] = append(json.RawMessage(nil), payload...)
	if err := f.errByKey[machineID+"|"+kind]; err != nil {
		return nil, err
	}
	if err := f.errs[kind]; err != nil {
		return nil, err
	}
	if byKind, ok := f.resByMachine[machineID]; ok {
		if v, ok := byKind[kind]; ok {
			return v, nil
		}
	}
	return f.res[kind], nil
}

func (f *fakeNode) count(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == kind {
			n++
		}
	}
	return n
}

func TestConfigListNormalizesEmptyItems(t *testing.T) {
	n := &fakeNode{res: map[string]any{"process.config.list": proto.ProcessConfigListOut{}}}
	out, err := ConfigList(context.Background(), n, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Items == nil || len(out.Items) != 0 {
		t.Fatalf("空清单应返回空数组: %+v", out)
	}
	if n.calls[0] != "process.config.list" || n.deadline != NodeDeadline {
		t.Fatalf("调用不对: %v %v", n.calls, n.deadline)
	}
}

func TestNodePendingBecomesError(t *testing.T) {
	n := &fakeNode{res: map[string]any{"process.config.list": proto.Pending{TaskID: "t1", State: "pending"}}}
	if _, err := ConfigList(context.Background(), n, "m1"); err == nil || !strings.Contains(err.Error(), "节点未在超时内响应") {
		t.Fatalf("Pending 应转成错误，实际 %v", err)
	}
}

func TestStartUsesRunDeadlineAndPassesPayload(t *testing.T) {
	n := &fakeNode{res: map[string]any{"process.start": proto.ProcessRunOut{Action: "start", Output: "ok"}}}
	in := proto.ProcessRunIn{Path: "/data/proc", StartScript: "start.sh", StopScript: "stop.sh", Note: "x", Mark: "svc-a"}
	out, err := Start(context.Background(), n, "m1", in)
	if err != nil {
		t.Fatal(err)
	}
	if out.Action != "start" || out.Output != "ok" {
		t.Fatalf("结果不对: %+v", out)
	}
	if n.deadline != RunDeadline {
		t.Fatalf("启动超时应为 RunDeadline，实际 %v", n.deadline)
	}
	var got proto.ProcessRunIn
	if err := json.Unmarshal(n.payload["process.start"], &got); err != nil {
		t.Fatal(err)
	}
	if got != in {
		t.Fatalf("载荷不对: %+v", got)
	}
}

func TestConfigDeleteAndNodeError(t *testing.T) {
	n := &fakeNode{errs: map[string]error{"process.config.delete": errors.New("配置不存在")}}
	if err := ConfigDelete(context.Background(), n, "m1", "pcfg_1"); err == nil || err.Error() != "配置不存在" {
		t.Fatalf("应透传节点错误，实际 %v", err)
	}
}

func TestSummaryFiltersAndHostErrors(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	old := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	n := &fakeNode{resByMachine: map[string]map[string]any{
		"m1": {"process.config.list": proto.ProcessConfigListOut{Items: []proto.ProcessConfig{
			{ID: "c1", Mark: "订单服务", Path: "/opt/order", StartScript: "start.sh", StopScript: "stop.sh"},
			{ID: "c2", Mark: "支付服务", Path: "/opt/pay", StartScript: "start.sh", StopScript: "stop.sh"},
		}}},
		"m2": {"process.config.list": proto.ProcessConfigListOut{Items: []proto.ProcessConfig{
			{ID: "c3", Mark: "订单查询", Path: "/srv/order", StartScript: "start.sh", StopScript: "stop.sh"},
		}}},
		"m5": {"process.config.list": proto.Pending{TaskID: "t1", State: "pending"}},
	}}
	machines := []Machine{
		{ID: "m1", HostIP: "10.0.0.1", LastSeenAt: now, Capabilities: []string{"process"}},
		{ID: "m2", HostIP: "10.0.0.2", LastSeenAt: now, Capabilities: []string{"process"}},
		{ID: "m3", HostIP: "10.0.0.3", LastSeenAt: old, Capabilities: []string{"process"}},
		{ID: "m4", HostIP: "10.0.0.4", LastSeenAt: now, Capabilities: []string{"fs"}},
		{ID: "m5", HostIP: "10.0.0.5", LastSeenAt: now, Capabilities: []string{"process"}},
	}
	out := Summary(context.Background(), n, machines, SummaryFilter{IP: "10.0.0", Path: "order", Mark: "订单"})
	if len(out.Items) != 2 {
		t.Fatalf("组合过滤应命中 2 条: %+v", out.Items)
	}
	if out.Items[0].ID != "c1" || out.Items[0].HostIP != "10.0.0.1" || out.Items[0].MachineID != "m1" || out.Items[0].Mark != "订单服务" {
		t.Fatalf("第一条不对: %+v", out.Items[0])
	}
	if out.Items[1].ID != "c3" || out.Items[1].HostIP != "10.0.0.2" {
		t.Fatalf("第二条不对: %+v", out.Items[1])
	}
	if len(out.Errors) != 2 {
		t.Fatalf("应记录离线与 Pending 两台错误: %+v", out.Errors)
	}
	var offline, pending bool
	for _, e := range out.Errors {
		if e.MachineID == "m3" && strings.Contains(e.Error, "离线") {
			offline = true
		}
		if e.MachineID == "m5" && strings.Contains(e.Error, "节点未在超时内响应") {
			pending = true
		}
		if e.MachineID == "m4" {
			t.Fatalf("无 process 能力主机不应出现在错误里: %+v", e)
		}
	}
	if !offline || !pending {
		t.Fatalf("错误类型不对: %+v", out.Errors)
	}
	// 大小写不敏感 + 仅 IP 过滤。
	out2 := Summary(context.Background(), n, machines, SummaryFilter{IP: "0.0.2"})
	if len(out2.Items) != 1 || out2.Items[0].ID != "c3" {
		t.Fatalf("IP 模糊过滤不对: %+v", out2.Items)
	}
	// 空结果也要是数组。
	out3 := Summary(context.Background(), n, machines, SummaryFilter{Mark: "不存在"})
	if out3.Items == nil || len(out3.Items) != 0 {
		t.Fatalf("空结果应为空数组: %+v", out3)
	}
}

func TestBatchRunResolvesConfigsAndReturnsPartialResults(t *testing.T) {
	c1 := proto.ProcessConfig{ID: "c1", Mark: "svc-a", Path: "/opt/a", StartScript: "start.sh", StopScript: "stop.sh", Note: "A"}
	c2 := proto.ProcessConfig{ID: "c2", Mark: "svc-b", Path: "/opt/b", StartScript: "start.sh", StopScript: "stop.sh"}
	c3 := proto.ProcessConfig{ID: "c3", Mark: "svc-c", Path: "/opt/c", StartScript: "start.sh", StopScript: "stop.sh"}
	n := &fakeNode{
		resByMachine: map[string]map[string]any{
			"m1": {
				"process.config.list": proto.ProcessConfigListOut{Items: []proto.ProcessConfig{c1, c2}},
				"process.start":       proto.ProcessRunOut{Action: "start", Output: "ok-a"},
			},
			"m2": {
				"process.config.list": proto.ProcessConfigListOut{Items: []proto.ProcessConfig{c3}},
			},
		},
		errByKey: map[string]error{"m2|process.start": errors.New("节点执行失败: boom")},
	}
	items := []BatchItem{{MachineID: "m1", ID: "c1"}, {MachineID: "m2", ID: "c3"}, {MachineID: "m1", ID: "missing"}, {MachineID: "m1", ID: "c2"}}
	out, err := BatchRun(context.Background(), n, "start", items, map[string]string{"m1": "10.0.0.1", "m2": "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Total != 4 || out.Succeeded != 2 || out.Failed != 2 || len(out.Results) != 4 {
		t.Fatalf("汇总计数不对: %+v", out)
	}
	if !out.Results[0].OK || out.Results[0].Mark != "svc-a" || out.Results[0].Path != "/opt/a" || out.Results[0].HostIP != "10.0.0.1" || out.Results[0].Output != "ok-a" {
		t.Fatalf("第一条结果不对: %+v", out.Results[0])
	}
	if out.Results[1].OK || !strings.Contains(out.Results[1].Error, "boom") || out.Results[1].HostIP != "10.0.0.2" {
		t.Fatalf("第二条应失败并保留主机信息: %+v", out.Results[1])
	}
	if out.Results[2].OK || out.Results[2].Error != "配置不存在" {
		t.Fatalf("第三条应配置不存在: %+v", out.Results[2])
	}
	if !out.Results[3].OK || out.Results[3].Mark != "svc-b" {
		t.Fatalf("第四条应成功: %+v", out.Results[3])
	}
	if n.count("process.config.list") != 2 {
		t.Fatalf("每台主机只应拉一次配置清单: %v", n.calls)
	}
	// 服务端按配置内容传参，不信任客户端传路径/脚本。
	var got proto.ProcessRunIn
	if err := json.Unmarshal(n.payloadByKey["m1|process.start"], &got); err != nil {
		t.Fatal(err)
	}
	if got.Path != "/opt/a" || got.Mark != "svc-a" || got.StartScript != "start.sh" {
		t.Fatalf("启动载荷应来自主机配置: %+v", got)
	}
}

func TestBatchRunListErrorAndStop(t *testing.T) {
	c1 := proto.ProcessConfig{ID: "c1", Mark: "svc-a", Path: "/opt/a", StartScript: "start.sh", StopScript: "stop.sh"}
	n := &fakeNode{
		resByMachine: map[string]map[string]any{
			"m1": {
				"process.config.list": proto.ProcessConfigListOut{Items: []proto.ProcessConfig{c1}},
				"process.stop":        proto.ProcessRunOut{Action: "stop", Output: "stopped"},
			},
		},
		errByKey: map[string]error{"m2|process.config.list": errors.New("节点未在超时内响应")},
	}
	out, err := BatchRun(context.Background(), n, "stop", []BatchItem{{MachineID: "m1", ID: "c1"}, {MachineID: "m2", ID: "c2"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Succeeded != 1 || out.Failed != 1 || out.Results[0].Output != "stopped" || !out.Results[0].OK {
		t.Fatalf("停止结果不对: %+v", out)
	}
	if out.Results[1].OK || !strings.Contains(out.Results[1].Error, "读配置清单失败") {
		t.Fatalf("清单读取失败应落到单条结果: %+v", out.Results[1])
	}
	if n.count("process.stop") != 1 {
		t.Fatalf("应调用一次 process.stop: %v", n.calls)
	}
	if _, err := BatchRun(context.Background(), n, "restart", nil, nil); err == nil {
		t.Fatal("非法动作应报错")
	}
}
