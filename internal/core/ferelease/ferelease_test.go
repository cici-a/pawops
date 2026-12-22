package ferelease

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"paw/internal/proto"
)

func zipBytes(t *testing.T, items map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(items))
	for n := range items {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(items[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeNode struct {
	state       proto.FeStateOut
	configList  proto.FeConfigListOut
	calls       []string
	chunks      map[int64][]byte
	deployIn    *proto.FeDeployIn
	configPut   int
	configPutIn *proto.FeConfigPutIn
	err         error
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls = append(f.calls, kind)
	if f.err != nil {
		return nil, f.err
	}
	switch kind {
	case "fe.state":
		return f.state, nil
	case "fe.config.list":
		return f.configList, nil
	case "fe.config.put":
		f.configPut++
		var in proto.FeConfigPutIn
		_ = json.Unmarshal(payload, &in)
		f.configPutIn = &in
		return proto.FeConfigPutOut{Item: proto.FeConfigItem{ID: "cfg_1", Path: in.Path, Dir: in.Dir}}, nil
	case "fe.upload.open":
		return proto.FeUploadOpenOut{}, nil
	case "fe.upload.chunk":
		var in proto.FeUploadChunkIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		data, err := base64.StdEncoding.DecodeString(in.Data)
		if err != nil {
			return nil, err
		}
		if f.chunks == nil {
			f.chunks = map[int64][]byte{}
		}
		f.chunks[in.Offset] = data
		return proto.FeUploadChunkOut{Written: int64(len(data))}, nil
	case "fe.deploy":
		var in proto.FeDeployIn
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, err
		}
		f.deployIn = &in
		return proto.FeDeployOut{Target: "/data/web/dist", ZipName: in.ZipName, ZipSHA256: in.SHA256, ZipSize: in.ZipSize, Backups: []proto.FeBackup{}}, nil
	case "fe.upload.abort":
		return proto.FeUploadAbortOut{}, nil
	default:
		return nil, errors.New("unexpected kind " + kind)
	}
}

func TestUploadSkipsWhenSameContent(t *testing.T) {
	data := zipBytes(t, map[string]string{"dist/index.html": "v1"})
	tmp := filepath.Join(t.TempDir(), "pkg.zip")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	fn := &fakeNode{
		state: proto.FeStateOut{
			Path:    "/data/web",
			Dir:     "dist",
			Target:  "/data/web/dist",
			Current: proto.FeCurrent{Exists: true, ZipName: "v1.zip", ZipSHA256: sha},
			Keep:    5,
		},
		configList: proto.FeConfigListOut{Items: []proto.FeConfigItem{{ID: "cfg_1", Mark: "site", Path: "/data/web", Dir: "dist", Note: "keep-note"}}},
	}
	out, err := Upload(context.Background(), fn, "m1", "/data/web", "dist", tmp, "v1.zip", int64(len(data)), sha, "tester", "site")
	if err != nil {
		t.Fatalf("Upload 失败: %v", err)
	}
	if !out.Skipped || !strings.Contains(out.Message, "相同内容") {
		t.Errorf("同内容应跳过: %+v", out)
	}
	for _, c := range fn.calls {
		if strings.HasPrefix(c, "fe.upload.") || c == "fe.deploy" {
			t.Errorf("跳过时不该下发上传/上线任务: %v", fn.calls)
		}
	}
	if fn.configPut != 1 {
		t.Errorf("跳过时也应确保配置已加入清单: calls=%v", fn.calls)
	}
	if fn.configPutIn == nil || fn.configPutIn.Note != "keep-note" || fn.configPutIn.Mark != "site" {
		t.Errorf("跳过时不应清空已有备注: %+v", fn.configPutIn)
	}
}

func TestUploadChunksAndDeploy(t *testing.T) {
	// 造一个压缩后仍超过 1 MiB 的 zip，验证分片。
	raw := make([]byte, (1<<20)+1024)
	x := uint32(123456789)
	for i := range raw {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		raw[i] = byte(x)
	}
	content := string(raw)
	data := zipBytes(t, map[string]string{"dist/big.txt": content})
	tmp := filepath.Join(t.TempDir(), "pkg.zip")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	fn := &fakeNode{state: proto.FeStateOut{Path: "/data/web", Dir: "dist", Target: "/data/web/dist", Keep: 7}}
	out, err := Upload(context.Background(), fn, "m1", "/data/web", "dist", tmp, "big.zip", int64(len(data)), sha, "tester", "")
	if err != nil {
		t.Fatalf("Upload 失败: %v", err)
	}
	if out.Skipped || out.Target != "/data/web/dist" {
		t.Errorf("上线结果不对: %+v", out)
	}
	if fn.deployIn == nil {
		t.Fatal("应调用 fe.deploy")
	}
	if fn.deployIn.Keep != 7 || fn.deployIn.Operator != "tester" || fn.deployIn.SHA256 != sha || fn.deployIn.ZipSize != int64(len(data)) {
		t.Errorf("deploy 入参不对: %+v", fn.deployIn)
	}
	if len(fn.chunks) < 2 {
		t.Errorf("超过 1 MiB 应当分片: %d 片", len(fn.chunks))
	}
	offsets := make([]int64, 0, len(fn.chunks))
	for off := range fn.chunks {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	var got []byte
	for _, off := range offsets {
		got = append(got, fn.chunks[off]...)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("分片拼接后与 zip 不一致: got %d want %d", len(got), len(data))
	}
}

func TestUploadRejectsBadTargetBeforeNode(t *testing.T) {
	fn := &fakeNode{}
	if _, err := Upload(context.Background(), fn, "m1", "relative/path", "dist", "x", "x.zip", 1, "x", "", ""); err == nil {
		t.Fatal("相对路径应当拒绝")
	}
	if len(fn.calls) != 0 {
		t.Errorf("参数不合法时不该调用节点: %v", fn.calls)
	}
	if _, err := Rollback(context.Background(), fn, "m1", "/data/web", "dist", "../evil", ""); err == nil {
		t.Fatal("带路径的 backup 应当拒绝")
	}
}
