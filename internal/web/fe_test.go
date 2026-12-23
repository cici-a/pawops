package web

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"paw/internal/proto"
)

type fakeFeNode struct {
	state      proto.FeStateOut
	keep       int
	items      []proto.FeConfigItem
	calls      []string
	nextID     int
	deployIn   *proto.FeDeployIn
	rollbackIn *proto.FeRollbackIn
	err        error
}

func (f *fakeFeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls = append(f.calls, kind)
	if f.err != nil {
		return nil, f.err
	}
	switch kind {
	case "fe.state":
		return f.state, nil
	case "fe.config.list":
		items := f.items
		if items == nil {
			items = []proto.FeConfigItem{}
		}
		return proto.FeConfigListOut{Items: items}, nil
	case "fe.config.put":
		var in proto.FeConfigPutIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		if in.ID == "" {
			for i := range f.items {
				if f.items[i].Path == in.Path && f.items[i].Dir == in.Dir {
					return proto.FeConfigPutOut{Item: f.items[i]}, nil
				}
			}
			f.nextID++
			it := proto.FeConfigItem{ID: fmt.Sprintf("cfg_%d", f.nextID), Mark: in.Mark, Path: in.Path, Dir: in.Dir, Note: in.Note}
			f.items = append(f.items, it)
			return proto.FeConfigPutOut{Item: it}, nil
		}
		for i := range f.items {
			if f.items[i].ID == in.ID {
				f.items[i].Mark = in.Mark
				f.items[i].Path = in.Path
				f.items[i].Dir = in.Dir
				f.items[i].Note = in.Note
				return proto.FeConfigPutOut{Item: f.items[i]}, nil
			}
		}
		return nil, errors.New("配置不存在")
	case "fe.config.delete":
		var in proto.FeConfigDeleteIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		for i := range f.items {
			if f.items[i].ID == in.ID {
				f.items = append(f.items[:i], f.items[i+1:]...)
				return proto.FeConfigDeleteOut{OK: true}, nil
			}
		}
		return nil, errors.New("配置不存在")
	case "fe.settings.get":
		k := f.keep
		if k == 0 {
			k = 5
		}
		return proto.FeSettingsOut{Keep: k}, nil
	case "fe.settings.set":
		var in proto.FeSettingsSetIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		f.keep = in.Keep
		return proto.FeSettingsOut{Keep: in.Keep}, nil
	case "fe.upload.open":
		return proto.FeUploadOpenOut{}, nil
	case "fe.upload.chunk":
		return proto.FeUploadChunkOut{}, nil
	case "fe.upload.abort":
		return proto.FeUploadAbortOut{}, nil
	case "fe.deploy":
		var in proto.FeDeployIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		f.deployIn = &in
		target := f.state.Target
		if target == "" {
			target = in.Path + "/" + in.Dir
		}
		return proto.FeDeployOut{
			Target: target, ZipName: in.ZipName, ZipSHA256: in.SHA256, ZipSize: in.ZipSize,
			Backup: "bak_" + in.Dir + "_20261216.tar.gz", BackupCreated: true,
			Backups: []proto.FeBackup{{Name: "bak_" + in.Dir + "_20261216.tar.gz", Size: 100}},
		}, nil
	case "fe.rollback":
		var in proto.FeRollbackIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		f.rollbackIn = &in
		return proto.FeRollbackOut{Target: in.Path + "/" + in.Dir, Backup: in.Backup, Backups: []proto.FeBackup{}}, nil
	default:
		return nil, errors.New("unexpected kind " + kind)
	}
}

func feZipBytes(t *testing.T, files map[string]string) []byte {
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

func doFeBody(t *testing.T, h http.Handler, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	_, cookie := cachedLoginCookie(t, h, "boss", "secret")
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestConsoleFeRequiresAuth(t *testing.T) {
	_, _, h := consoleRig(t)
	paths := []string{
		"/console/api/fe/state?machineId=m&path=/data/web&dir=dist",
		"/console/api/fe/config?machineId=m",
		"/console/api/fe/settings?machineId=m",
	}
	for _, p := range paths {
		w := doConsole(t, h, http.MethodGet, p, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应当 401，实际 %d", p, w.Code)
		}
	}
	w := doConsole(t, h, http.MethodPost, "/console/api/fe/upload?machineId=m&path=/data/web&dir=dist", "", "")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("upload 未认证应当 401，实际 %d", w.Code)
	}
}

func TestConsoleFeRejectsBadZipBeforeNode(t *testing.T) {
	c, _, h := consoleRig(t)
	fn := &fakeFeNode{}
	c.node = fn
	zb := feZipBytes(t, map[string]string{"index.html": "root"})
	w := doFeBody(t, h, http.MethodPost,
		"/console/api/fe/upload?machineId=m&path=/data/web&dir=dist&mark=site&zipName=a.zip", zb)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("根目录散落文件应当 400，实际 %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "根目录") {
		t.Errorf("错误信息应说明根目录散落文件: %s", w.Body.String())
	}
	if len(fn.calls) != 0 {
		t.Errorf("zip 校验失败不该调用节点: %v", fn.calls)
	}
}

func TestConsoleFeConfigAndSettings(t *testing.T) {
	c, _, h := consoleRig(t)
	fn := &fakeFeNode{}
	c.node = fn

	w := doConsole(t, h, http.MethodGet, "/console/api/fe/config?machineId=m", "boss", "secret")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("空配置列表响应不对: %d %s", w.Code, w.Body.String())
	}
	body := []byte(`{"machineId":"m","mark":"site","path":"/data/web","dir":"dist","note":"主站"}`)
	w = doFeBody(t, h, http.MethodPost, "/console/api/fe/config", body)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dir":"dist"`) {
		t.Fatalf("新增配置失败: %d %s", w.Code, w.Body.String())
	}
	w = doConsole(t, h, http.MethodGet, "/console/api/fe/config?machineId=m", "boss", "secret")
	if !strings.Contains(w.Body.String(), "主站") {
		t.Fatalf("配置列表应包含新增项: %s", w.Body.String())
	}
	id := fn.items[0].ID
	w = doConsole(t, h, http.MethodDelete, "/console/api/fe/config?machineId=m&id="+id, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("删除配置失败: %d %s", w.Code, w.Body.String())
	}
	w = doConsole(t, h, http.MethodGet, "/console/api/fe/config?machineId=m", "boss", "secret")
	if strings.Contains(w.Body.String(), "主站") {
		t.Fatalf("删除后不应还在列表: %s", w.Body.String())
	}

	w = doConsole(t, h, http.MethodGet, "/console/api/fe/settings?machineId=m", "boss", "secret")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"keep":5`) {
		t.Fatalf("默认保留数量应为 5: %d %s", w.Code, w.Body.String())
	}
	w = doFeBody(t, h, http.MethodPut, "/console/api/fe/settings", []byte(`{"machineId":"m","keep":8}`))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"keep":8`) {
		t.Fatalf("保存保留数量失败: %d %s", w.Code, w.Body.String())
	}
	w = doFeBody(t, h, http.MethodPut, "/console/api/fe/settings", []byte(`{"machineId":"m","keep":51}`))
	if w.Code != http.StatusBadRequest {
		t.Errorf("keep=51 应当 400，实际 %d", w.Code)
	}
}

func TestConsoleFeUploadAndIdempotentSkip(t *testing.T) {
	c, _, h := consoleRig(t)
	fn := &fakeFeNode{state: proto.FeStateOut{Path: "/data/web", Dir: "dist", Target: "/data/web/dist", Keep: 5}}
	c.node = fn
	zb := feZipBytes(t, map[string]string{"dist/index.html": "v1"})
	sum := sha256.Sum256(zb)
	sha := hex.EncodeToString(sum[:])
	url := "/console/api/fe/upload?machineId=m&path=/data/web&dir=dist&mark=site&zipName=v1.zip"
	w := doFeBody(t, h, http.MethodPost, url, zb)
	if w.Code != http.StatusOK {
		t.Fatalf("上传上线失败: %d %s", w.Code, w.Body.String())
	}
	if fn.deployIn == nil || fn.deployIn.SHA256 != sha || fn.deployIn.ZipName != "v1.zip" || fn.deployIn.Operator != "boss" {
		t.Fatalf("deploy 入参不对: %+v", fn.deployIn)
	}
	if !strings.Contains(w.Body.String(), `"target":"/data/web/dist"`) {
		t.Errorf("响应应含目标路径: %s", w.Body.String())
	}

	// 同内容再传：跳过上传与切换，但仍确保配置已加入清单。
	fn.calls = nil
	fn.deployIn = nil
	fn.state.Current = proto.FeCurrent{Exists: true, ZipName: "v1.zip", ZipSHA256: sha}
	w = doFeBody(t, h, http.MethodPost, url, zb)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"skipped":true`) {
		t.Fatalf("同内容应跳过: %d %s", w.Code, w.Body.String())
	}
	for _, call := range fn.calls {
		if strings.HasPrefix(call, "fe.upload.") || call == "fe.deploy" {
			t.Errorf("跳过时不该下发上传/上线任务: %v", fn.calls)
		}
	}
	if fn.deployIn != nil {
		t.Error("跳过时不该调用 deploy")
	}
	foundCfg := false
	for _, call := range fn.calls {
		if call == "fe.config.put" {
			foundCfg = true
		}
	}
	if !foundCfg {
		t.Errorf("跳过时应确保配置加入清单: %v", fn.calls)
	}
}

func TestConsoleFeRollback(t *testing.T) {
	c, _, h := consoleRig(t)
	fn := &fakeFeNode{}
	c.node = fn
	w := doFeBody(t, h, http.MethodPost, "/console/api/fe/rollback",
		[]byte(`{"machineId":"m","path":"/data/web","dir":"dist","backup":"bak_dist_20261216.tar.gz"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("回退失败: %d %s", w.Code, w.Body.String())
	}
	if fn.rollbackIn == nil || fn.rollbackIn.Backup != "bak_dist_20261216.tar.gz" || fn.rollbackIn.Operator != "boss" {
		t.Errorf("rollback 入参不对: %+v", fn.rollbackIn)
	}
	w = doFeBody(t, h, http.MethodPost, "/console/api/fe/rollback",
		[]byte(`{"machineId":"m","path":"/data/web","dir":"dist","backup":""}`))
	if w.Code != http.StatusBadRequest {
		t.Errorf("缺 backup 应 400，实际 %d", w.Code)
	}
}
