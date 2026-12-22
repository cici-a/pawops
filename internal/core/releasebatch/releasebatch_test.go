package releasebatch

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/proto"
)

type fakeNode struct {
	mu        sync.Mutex
	calls     []string
	feLists   map[string]proto.FeConfigListOut
	fileLists map[string]proto.BeFileConfigListOut
	errByKey  map[string]error
	deployErr map[string]error
	payloads  map[string][]byte
}

func (n *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := machineID + "|" + kind
	n.calls = append(n.calls, key)
	if n.payloads == nil {
		n.payloads = map[string][]byte{}
	}
	n.payloads[key] = append([]byte(nil), payload...)
	if err := n.errByKey[key]; err != nil {
		return nil, err
	}
	switch kind {
	case "fe.config.list", "be.dir.config.list":
		if out, ok := n.feLists[key]; ok {
			return out, nil
		}
		return proto.FeConfigListOut{Items: []proto.FeConfigItem{}}, nil
	case "be.file.config.list":
		if out, ok := n.fileLists[key]; ok {
			return out, nil
		}
		return proto.BeFileConfigListOut{Items: []proto.BeFileConfig{}}, nil
	case "fe.state", "be.dir.state":
		return proto.FeStateOut{Path: "/data/web", Dir: "dist", Target: "/data/web/dist", Keep: 5}, nil
	case "fe.upload.open", "be.dir.upload.open":
		return proto.FeUploadOpenOut{}, nil
	case "fe.upload.chunk", "be.dir.upload.chunk":
		return proto.FeUploadChunkOut{}, nil
	case "fe.upload.abort", "be.dir.upload.abort":
		return proto.FeUploadAbortOut{}, nil
	case "fe.deploy", "be.dir.deploy":
		if err := n.deployErr[machineID]; err != nil {
			return nil, err
		}
		return proto.FeDeployOut{
			Target: "/data/web/dist", ZipName: "v1.zip", Backup: "bak_dist_20261222.tar.gz", BackupCreated: true,
			Backups: []proto.FeBackup{{Name: "bak_dist_20261222.tar.gz", Size: 10}},
		}, nil
	case "fe.config.put", "be.dir.config.put":
		return proto.FeConfigPutOut{}, nil
	case "be.file.upload.open":
		return proto.BeFileUploadOpenOut{}, nil
	case "be.file.upload.chunk":
		return proto.BeFileUploadChunkOut{}, nil
	case "be.file.upload.abort":
		return proto.BeFileUploadAbortOut{}, nil
	case "be.file.deploy":
		if err := n.deployErr[machineID]; err != nil {
			return nil, err
		}
		return proto.BeFileDeployOut{
			Target: "/data/app/app.jar", FileName: "app.jar", Backup: "app.jar_20261222", BackupCreated: true,
			Backups: []proto.BeFileBackup{{Name: "app.jar_20261222", Size: 10}}, Message: "上线成功",
		}, nil
	}
	return map[string]any{}, nil
}

func (n *fakeNode) hasCall(prefix string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.calls {
		if strings.Contains(c, prefix) {
			return true
		}
	}
	return false
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "upload.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSummaryFeFiltersOfflineAndErrors(t *testing.T) {
	node := &fakeNode{
		feLists: map[string]proto.FeConfigListOut{
			"a|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c1", Mark: "Order-A", Path: "/data/web", Dir: "dist"},
				{ID: "c2", Mark: "other", Path: "/data/other", Dir: "dist"},
			}},
			"b|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c3", Mark: "order-b", Path: "/data/web", Dir: "dist"},
			}},
		},
		errByKey: map[string]error{"e|fe.config.list": errors.New("节点执行失败")},
	}
	now := time.Now().UTC().Format(time.RFC3339)
	machines := []Machine{
		{ID: "a", HostIP: "10.0.0.1", LastSeenAt: now, Capabilities: []string{"fe"}},
		{ID: "b", HostIP: "10.0.0.2", LastSeenAt: now, Capabilities: []string{"fe"}},
		{ID: "c", HostIP: "10.0.0.3", LastSeenAt: time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339), Capabilities: []string{"fe"}},
		{ID: "d", HostIP: "10.0.0.4", LastSeenAt: now, Capabilities: []string{"be"}},
		{ID: "e", HostIP: "10.0.0.5", LastSeenAt: now, Capabilities: []string{"fe"}},
	}
	out := SummaryFe(context.Background(), node, machines, SummaryFilter{Mark: "order"})
	if len(out.Items) != 2 {
		t.Fatalf("应命中 2 条（忽略大小写模糊匹配）: %+v", out.Items)
	}
	if len(out.Errors) != 2 {
		t.Fatalf("应返回离线与读取失败 2 个主机错误: %+v", out.Errors)
	}
	out = SummaryFe(context.Background(), node, machines, SummaryFilter{IP: "10.0.0.2", Path: "/data/web", Mark: "order"})
	if len(out.Items) != 1 || out.Items[0].MachineID != "b" || out.Items[0].HostIP != "10.0.0.2" {
		t.Fatalf("组合过滤结果不对: %+v", out.Items)
	}
}

func TestBatchUploadPreflight(t *testing.T) {
	node := &fakeNode{
		feLists: map[string]proto.FeConfigListOut{
			"a|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c1", Mark: "order-a", Path: "/data/web", Dir: "dist"},
				{ID: "c2", Mark: "", Path: "/data/web", Dir: "legacy"},
				{ID: "c3", Mark: "other", Path: "/data/web", Dir: "other"},
			}},
			"b|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c4", Mark: "ORDER-A", Path: "/data/web", Dir: "dist"},
			}},
		},
	}
	zipPath := writeTemp(t, makeZip(t, map[string]string{"dist/index.html": "v1"}))
	hostIPs := map[string]string{"a": "10.0.0.1", "b": "10.0.0.2"}

	if _, err := BatchUploadFe(context.Background(), node, nil, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err == nil {
		t.Fatal("空 items 应拒绝")
	}
	many := make([]BatchItem, 21)
	for i := range many {
		many[i] = BatchItem{MachineID: "a", ID: "c1"}
	}
	if _, err := BatchUploadFe(context.Background(), node, many, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err == nil {
		t.Fatal("超过 20 条应拒绝")
	}
	// 标识不一致：拒绝且不产生任何上传调用。
	if _, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "c1"}, {MachineID: "a", ID: "c3"},
	}, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err == nil || !strings.Contains(err.Error(), "标识不一致") {
		t.Fatalf("标识不一致应拒绝: %v", err)
	}
	if node.hasCall("fe.deploy") {
		t.Fatal("预检失败不应调用节点上传")
	}
	// 存在无标识配置：拒绝。
	if _, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "c1"}, {MachineID: "a", ID: "c2"},
	}, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err == nil || !strings.Contains(err.Error(), "未设置标识") {
		t.Fatalf("空标识应拒绝: %v", err)
	}
	// 配置不存在：拒绝。
	if _, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "missing"},
	}, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err == nil || !strings.Contains(err.Error(), "配置不存在") {
		t.Fatalf("缺失配置应拒绝: %v", err)
	}
	// 同标识不同主机（忽略大小写）允许。
	if _, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "c1"}, {MachineID: "b", ID: "c4"},
	}, hostIPs, zipPath, "v1.zip", 10, "sum", "tester"); err != nil {
		t.Fatalf("同标识跨主机应允许: %v", err)
	}
	// 非法 zip（根目录散落文件）：按单项失败返回，不上传。
	badZip := writeTemp(t, makeZip(t, map[string]string{"index.html": "v1"}))
	node.calls = nil
	out, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "c1"},
	}, hostIPs, badZip, "v1.zip", 10, "sum", "tester")
	if err != nil {
		t.Fatalf("非法 zip 不应整批报错: %v", err)
	}
	if out.Failed != 1 || out.Succeeded != 0 || out.Results[0].Error == "" {
		t.Fatalf("非法 zip 应返回单项失败: %+v", out)
	}
	if node.hasCall("fe.deploy") {
		t.Fatal("非法 zip 不应调用上传")
	}
}

func TestBatchUploadFePartialAndSkipped(t *testing.T) {
	node := &fakeNode{
		feLists: map[string]proto.FeConfigListOut{
			"a|fe.config.list": {Items: []proto.FeConfigItem{{ID: "c1", Mark: "order", Path: "/data/web", Dir: "dist"}}},
			"b|fe.config.list": {Items: []proto.FeConfigItem{{ID: "c2", Mark: "order", Path: "/data/web", Dir: "dist"}}},
		},
		deployErr: map[string]error{"b": errors.New("节点执行失败")},
	}
	data := makeZip(t, map[string]string{"dist/index.html": "v1"})
	zipPath := writeTemp(t, data)
	hostIPs := map[string]string{"a": "10.0.0.1", "b": "10.0.0.2"}
	out, err := BatchUploadFe(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "c1"}, {MachineID: "b", ID: "c2"},
	}, hostIPs, zipPath, "v1.zip", int64(len(data)), "sum", "tester")
	if err != nil {
		t.Fatalf("批量上传失败: %v", err)
	}
	if out.Total != 2 || out.Succeeded != 1 || out.Failed != 1 {
		t.Fatalf("汇总不对: %+v", out)
	}
	if out.Mark != "order" || out.Results[0].HostIP != "10.0.0.1" || !out.Results[0].OK || out.Results[1].OK || out.Results[1].Error == "" {
		t.Fatalf("逐项结果不对: %+v", out.Results)
	}
}

func TestBatchUploadBeFileMarksAndSuccess(t *testing.T) {
	node := &fakeNode{
		fileLists: map[string]proto.BeFileConfigListOut{
			"a|be.file.config.list": {Items: []proto.BeFileConfig{
				{ID: "f1", Mark: "app", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
			}},
			"b|be.file.config.list": {Items: []proto.BeFileConfig{
				{ID: "f2", Mark: "other", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
			}},
		},
	}
	path := writeTemp(t, []byte("jar-bytes"))
	hostIPs := map[string]string{"a": "10.0.0.1", "b": "10.0.0.2"}
	if _, err := BatchUploadBeFile(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "f1"}, {MachineID: "b", ID: "f2"},
	}, hostIPs, path, "app.jar", 9, "sum", "tester"); err == nil || !strings.Contains(err.Error(), "标识不一致") {
		t.Fatalf("单文件标识不一致应拒绝: %v", err)
	}
	if node.hasCall("be.file.upload.open") {
		t.Fatal("预检失败不应调用单文件上传")
	}
	node.fileLists["b|be.file.config.list"] = proto.BeFileConfigListOut{Items: []proto.BeFileConfig{
		{ID: "f2", Mark: "APP", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
	}}
	out, err := BatchUploadBeFile(context.Background(), node, []BatchItem{
		{MachineID: "a", ID: "f1"}, {MachineID: "b", ID: "f2"},
	}, hostIPs, path, "app.jar", 9, "sum", "tester")
	if err != nil {
		t.Fatalf("单文件批量上传失败: %v", err)
	}
	if out.Total != 2 || out.Succeeded != 2 || out.Failed != 0 {
		t.Fatalf("单文件汇总不对: %+v", out)
	}
	if out.Results[0].FileName != "app.jar" || out.Results[0].Mark != "app" {
		t.Fatalf("单文件结果字段不对: %+v", out.Results[0])
	}
}
