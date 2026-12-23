package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/proto"
)

type releaseWebNode struct {
	mu       sync.Mutex
	calls    []string
	feLists  map[string]proto.FeConfigListOut
	beDir    map[string]proto.FeConfigListOut
	fileList map[string]proto.BeFileConfigListOut
	errs     map[string]error
}

func (n *releaseWebNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := machineID + "|" + kind
	n.calls = append(n.calls, key)
	if err := n.errs[key]; err != nil {
		return nil, err
	}
	switch kind {
	case "fe.config.list":
		if out, ok := n.feLists[key]; ok {
			return out, nil
		}
		return proto.FeConfigListOut{Items: []proto.FeConfigItem{}}, nil
	case "be.dir.config.list":
		if out, ok := n.beDir[key]; ok {
			return out, nil
		}
		return proto.FeConfigListOut{Items: []proto.FeConfigItem{}}, nil
	case "be.file.config.list":
		if out, ok := n.fileList[key]; ok {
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
		return proto.FeDeployOut{Target: "/data/web/dist", ZipName: "v1.zip", Backup: "bak_dist_20261222.tar.gz", BackupCreated: true}, nil
	case "fe.config.put", "be.dir.config.put":
		return proto.FeConfigPutOut{}, nil
	case "be.file.upload.open":
		return proto.BeFileUploadOpenOut{}, nil
	case "be.file.upload.chunk":
		return proto.BeFileUploadChunkOut{}, nil
	case "be.file.upload.abort":
		return proto.BeFileUploadAbortOut{}, nil
	case "be.file.deploy":
		return proto.BeFileDeployOut{Target: "/data/app/app.jar", FileName: "app.jar", Message: "上线成功"}, nil
	}
	return map[string]any{}, nil
}

func (n *releaseWebNode) hasCall(prefix string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.calls {
		if strings.Contains(c, prefix) {
			return true
		}
	}
	return false
}

func releaseZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func doBatchUpload(t *testing.T, h http.Handler, path string, items any, fileName string, data []byte, basicUser, basicPass string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if cookie == nil && basicUser != "" {
		w, c := cachedLoginCookie(t, h, basicUser, basicPass)
		if c == nil {
			return w
		}
		cookie = c
	}
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{}
	q.Set("items", string(raw))
	q.Set("zipName", fileName)
	r := httptest.NewRequest(http.MethodPost, path+"?"+q.Encode(), bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/octet-stream")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestConsoleReleaseBatchSummaryAndPermissions(t *testing.T) {
	c, st, h := consoleRig(t)
	node := &releaseWebNode{
		feLists: map[string]proto.FeConfigListOut{
			"host-a|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c1", Mark: "order", Path: "/data/web", Dir: "dist"},
				{ID: "c2", Mark: "other", Path: "/data/other", Dir: "dist"},
			}},
		},
		beDir: map[string]proto.FeConfigListOut{
			"host-a|be.dir.config.list": {Items: []proto.FeConfigItem{
				{ID: "d1", Mark: "web", Path: "/data/web", Dir: "dist"},
			}},
		},
		fileList: map[string]proto.BeFileConfigListOut{
			"host-a|be.file.config.list": {Items: []proto.BeFileConfig{
				{ID: "f1", Mark: "app", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
			}},
		},
	}
	c.node = node
	enrollProcessHost(t, st, "host-a", "10.0.0.5", time.Now(), []string{"fe", "be"})

	if w := doConsole(t, h, http.MethodGet, "/console/api/fe/batch/configs?mark=ord", "boss", "secret"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"c1"`) || strings.Contains(w.Body.String(), `"id":"c2"`) {
		t.Fatalf("前端批量汇总过滤不对: %d %s", w.Code, w.Body.String())
	}
	if w := doConsole(t, h, http.MethodGet, "/console/api/be/dir/batch/configs?path=/data/web", "boss", "secret"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"d1"`) {
		t.Fatalf("后端目录批量汇总不对: %d %s", w.Code, w.Body.String())
	}
	if w := doConsole(t, h, http.MethodGet, "/console/api/be/file/batch/configs?mark=app", "boss", "secret"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"f1"`) {
		t.Fatalf("后端单文件批量汇总不对: %d %s", w.Code, w.Body.String())
	}
	if w := doConsole(t, h, http.MethodGet, "/console/api/fe/batch/configs", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，实际 %d", w.Code)
	}

	// 只读角色：可汇总，不可批量上传。
	w := doJSONReq(t, h, http.MethodPost, "/console/api/roles",
		map[string]any{"name": "fe-read", "enabled": true, "perms": []string{"fe.query"}}, "boss", "secret", nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("建角色失败: %d %s", w.Code, w.Body.String())
	}
	var rr map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &rr)
	roleID, _ := rr["id"].(string)
	w = doJSONReq(t, h, http.MethodPost, "/console/api/accounts",
		map[string]any{"userId": "feread", "name": "FE Read", "roleIds": []string{roleID}, "password": "Passw0rd!234"},
		"boss", "secret", nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("建账号失败: %d %s", w.Code, w.Body.String())
	}
	_, ck := loginCookie(t, h, "feread", "Passw0rd!234")
	if ck == nil {
		t.Fatal("登录失败")
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/auth/change-password",
		map[string]any{"oldPassword": "Passw0rd!234", "newPassword": "NewPassw0rd!567"}, "", "", ck)
	if w.Code != http.StatusOK {
		t.Fatalf("改密失败: %d %s", w.Code, w.Body.String())
	}
	_, ck = loginCookie(t, h, "feread", "NewPassw0rd!567")
	if ck == nil {
		t.Fatal("改密后登录失败")
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/fe/batch/configs", nil, "", "", ck); w.Code != http.StatusOK {
		t.Fatalf("只读账号汇总应 200，实际 %d %s", w.Code, w.Body.String())
	}
	if w := doBatchUpload(t, h, "/console/api/fe/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "c1"}}, "v1.zip", releaseZip(t), "", "", ck); w.Code != http.StatusForbidden {
		t.Fatalf("只读账号批量上传应 403，实际 %d %s", w.Code, w.Body.String())
	}
}

func TestConsoleReleaseBatchUploadAndAudit(t *testing.T) {
	c, st, h := consoleRig(t)
	node := &releaseWebNode{
		feLists: map[string]proto.FeConfigListOut{
			"host-a|fe.config.list": {Items: []proto.FeConfigItem{
				{ID: "c1", Mark: "order", Path: "/data/web", Dir: "dist"},
				{ID: "c2", Mark: "other", Path: "/data/web", Dir: "dist"},
				{ID: "c3", Mark: "", Path: "/data/web", Dir: "legacy"},
			}},
		},
		beDir: map[string]proto.FeConfigListOut{
			"host-a|be.dir.config.list": {Items: []proto.FeConfigItem{
				{ID: "d1", Mark: "web", Path: "/data/web", Dir: "dist"},
			}},
		},
		fileList: map[string]proto.BeFileConfigListOut{
			"host-a|be.file.config.list": {Items: []proto.BeFileConfig{
				{ID: "f1", Mark: "app", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
				{ID: "f2", Mark: "other", Path: "/data/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
			}},
		},
	}
	c.node = node
	enrollProcessHost(t, st, "host-a", "10.0.0.5", time.Now(), []string{"fe", "be"})
	zipData := releaseZip(t)

	// 标识不一致：400，且不触发上传。
	w := doBatchUpload(t, h, "/console/api/fe/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "c1"}, {"machineId": "host-a", "id": "c2"}},
		"v1.zip", zipData, "boss", "secret", nil)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "标识不一致") {
		t.Fatalf("标识不一致应 400，实际 %d %s", w.Code, w.Body.String())
	}
	if node.hasCall("fe.deploy") {
		t.Fatal("标识不一致不应上传")
	}
	// 无标识：400。
	w = doBatchUpload(t, h, "/console/api/fe/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "c3"}},
		"v1.zip", zipData, "boss", "secret", nil)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "未设置标识") {
		t.Fatalf("空标识应 400，实际 %d %s", w.Code, w.Body.String())
	}
	// 同标识单项成功。
	w = doBatchUpload(t, h, "/console/api/fe/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "c1"}},
		"v1.zip", zipData, "boss", "secret", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"succeeded":1`) {
		t.Fatalf("前端批量上传应成功: %d %s", w.Code, w.Body.String())
	}
	// 后端目录批量上传。
	w = doBatchUpload(t, h, "/console/api/be/dir/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "d1"}},
		"v1.zip", zipData, "boss", "secret", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"succeeded":1`) {
		t.Fatalf("后端目录批量上传应成功: %d %s", w.Code, w.Body.String())
	}
	// 后端单文件：标识不一致拒绝，同标识成功。
	w = doBatchUpload(t, h, "/console/api/be/file/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "f1"}, {"machineId": "host-a", "id": "f2"}},
		"app.jar", []byte("jar"), "boss", "secret", nil)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "标识不一致") {
		t.Fatalf("单文件标识不一致应 400，实际 %d %s", w.Code, w.Body.String())
	}
	w = doBatchUpload(t, h, "/console/api/be/file/batch/upload",
		[]map[string]string{{"machineId": "host-a", "id": "f1"}},
		"app.jar", []byte("jar"), "boss", "secret", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"succeeded":1`) {
		t.Fatalf("单文件批量上传应成功: %d %s", w.Code, w.Body.String())
	}
	// 单机新目标不填标识：400。
	w = doConsole(t, h, http.MethodPost, "/console/api/fe/upload?machineId=host-a&path=/data/web&dir=newdir&zipName=v1.zip", "boss", "secret")
	if w.Code != http.StatusBadRequest {
		// 无请求体时可能是 400 zip 为空，但必须不是 200。
		t.Fatalf("新目标缺标识不应成功: %d %s", w.Code, w.Body.String())
	}
	rows, _ := st.RecentAudit(context.Background(), 50)
	foundFEStarted, foundFEOK, foundBEFileOK, foundPartialOrError := false, false, false, false
	for _, r := range rows {
		if r.Tool == "fe.batch.upload" && r.ResultCode == "started" {
			foundFEStarted = true
		}
		if r.Tool == "fe.batch.upload" && r.ResultCode == "ok" {
			foundFEOK = true
		}
		if r.Tool == "be.file.batch.upload" && r.ResultCode == "ok" {
			foundBEFileOK = true
		}
		if r.Tool == "fe.batch.upload" && r.ResultCode == "error" {
			foundPartialOrError = true
		}
	}
	if !foundFEStarted || !foundFEOK || !foundBEFileOK || !foundPartialOrError {
		t.Fatalf("批量上传审计不完整: %+v", rows)
	}
}
