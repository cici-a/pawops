// Package containerop 是客户端容器能力：定时探测 Docker/Kubernetes 并打标签，
// 以及执行控制台发来的只读容器查询。
//
// 探测与查询都使用固定可执行文件和固定参数，不经过 shell；当前账号没有权限
// 或命令执行失败时，探测不会产生标签。
package containerop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"paw/internal/core/containercmd"
	"paw/internal/proto"
)

const (
	probeTimeout = 8 * time.Second
	queryTimeout = 15 * time.Second
)

// ProbeResult 是一次探测的结果。只有 OK=true 的项才会变成服务端标签。
type ProbeResult struct {
	Tag       string `json:"tag"`
	Kind      string `json:"kind"`
	Present   bool   `json:"present"`
	OK        bool   `json:"ok"`
	Version   string `json:"version,omitempty"`
	CheckedAt string `json:"checkedAt"`
	Error     string `json:"error,omitempty"`
}

type probeDetail struct {
	Kind      string `json:"kind"`
	Present   bool   `json:"present"`
	OK        bool   `json:"ok"`
	Version   string `json:"version,omitempty"`
	CheckedAt string `json:"checkedAt"`
	Error     string `json:"error,omitempty"`
}

type cmdResult struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
	TimedOut  bool
	Err       error
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.ToValidUTF8(b.buf.String(), "")
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// 以下两个变量在测试里替换成假实现，生产环境走真实 PATH 与 exec。
var (
	lookPathFn = exec.LookPath
	runCmdFn   = runCmdExec
)

func runCmdExec(ctx context.Context, name string, args ...string) cmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout := &limitedBuffer{limit: containercmd.MaxOutput}
	stderr := &limitedBuffer{limit: containercmd.MaxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	res := cmdResult{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Truncated: stdout.Truncated() || stderr.Truncated(),
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			return res
		}
		if ctx.Err() == context.DeadlineExceeded {
			res.TimedOut = true
			res.ExitCode = -1
			return res
		}
		res.Err = err
		res.ExitCode = -1
	}
	return res
}

func probeCommand(ctx context.Context, bin string, args ...string) (string, error) {
	p, err := lookPathFn(bin)
	if err != nil {
		return "", fmt.Errorf("未找到 %s 命令", bin)
	}
	cctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	res := runCmdFn(cctx, p, args...)
	if res.Err != nil {
		return "", res.Err
	}
	if res.TimedOut {
		return "", errors.New("命令执行超时")
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg == "" {
			msg = fmt.Sprintf("退出码 %d", res.ExitCode)
		}
		return "", errors.New(msg)
	}
	return strings.TrimSpace(res.Stdout), nil
}

func truncateProbe(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// Probe 探测 Docker 与 Kubernetes。
// Docker：docker info 正常；Kubernetes：kubectl version --client 正常且 cluster-info 连通。
// 当前账号无权限、命令不存在、命令失败或集群不可达都不会生成对应标签。
func Probe(ctx context.Context) []ProbeResult {
	now := time.Now().UTC().Format(time.RFC3339)
	out := make([]ProbeResult, 0, 2)

	// Docker
	dr := ProbeResult{Tag: proto.TagContainerDocker, Kind: "docker", CheckedAt: now}
	if _, err := lookPathFn(containercmd.DockerBinary); err != nil {
		dr.Error = "未找到 docker 命令"
	} else {
		dr.Present = true
		if v, err := probeCommand(ctx, containercmd.DockerBinary, "info", "--format", "{{.ServerVersion}}"); err != nil {
			dr.Error = truncateProbe(err.Error(), 300)
		} else {
			dr.OK = true
			dr.Version = truncateProbe(v, 120)
		}
	}
	out = append(out, dr)

	// Kubernetes
	kr := ProbeResult{Tag: proto.TagContainerK8s, Kind: "k8s", CheckedAt: now}
	if _, err := lookPathFn(containercmd.K8sBinary); err != nil {
		kr.Error = "未找到 kubectl 命令"
	} else {
		kr.Present = true
		if v, err := probeCommand(ctx, containercmd.K8sBinary, "version", "--client"); err != nil {
			kr.Error = truncateProbe(err.Error(), 300)
		} else if _, err := probeCommand(ctx, containercmd.K8sBinary, "cluster-info", "--request-timeout="+containercmd.RequestTimeout); err != nil {
			kr.Error = "集群连接失败: " + truncateProbe(err.Error(), 240)
		} else {
			kr.OK = true
			kr.Version = truncateProbe(firstLine(v), 120)
		}
	}
	out = append(out, kr)
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

// Tags 把探测结果转成心跳上报的标签：只有 OK 的项才带标签。
func Tags(results []ProbeResult) []proto.MachineTag {
	out := []proto.MachineTag{}
	for _, r := range results {
		if !r.OK {
			continue
		}
		d := probeDetail{
			Kind:      r.Kind,
			Present:   r.Present,
			OK:        r.OK,
			Version:   r.Version,
			CheckedAt: r.CheckedAt,
		}
		b, err := json.Marshal(d)
		if err != nil {
			continue
		}
		out = append(out, proto.MachineTag{Tag: r.Tag, Detail: string(b)})
	}
	return out
}

func queryExec(ctx context.Context, kind, op, bin string, argv []string) (proto.ContainerQueryOut, error) {
	p, err := lookPathFn(bin)
	if err != nil {
		return proto.ContainerQueryOut{}, fmt.Errorf("未找到 %s 命令", bin)
	}
	cctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	start := time.Now()
	res := runCmdFn(cctx, p, argv...)
	out := proto.ContainerQueryOut{
		Kind:       kind,
		Op:         op,
		Command:    append([]string{bin}, argv...),
		Stdout:     res.Stdout,
		Stderr:     res.Stderr,
		ExitCode:   res.ExitCode,
		Truncated:  res.Truncated,
		TimedOut:   res.TimedOut,
		DurationMs: time.Since(start).Milliseconds(),
		At:         time.Now().UTC().Format(time.RFC3339),
	}
	if res.Err != nil {
		return proto.ContainerQueryOut{}, res.Err
	}
	return out, nil
}

// DockerQuery 执行 Docker 只读查询。
func DockerQuery(ctx context.Context, in proto.ContainerDockerQueryIn) (proto.ContainerQueryOut, error) {
	argv, err := containercmd.DockerArgv(in)
	if err != nil {
		return proto.ContainerQueryOut{}, err
	}
	return queryExec(ctx, "docker", strings.TrimSpace(in.Op), containercmd.DockerBinary, argv)
}

// K8sQuery 执行 Kubernetes 只读查询。
func K8sQuery(ctx context.Context, in proto.ContainerK8sQueryIn) (proto.ContainerQueryOut, error) {
	argv, err := containercmd.K8sArgv(in)
	if err != nil {
		return proto.ContainerQueryOut{}, err
	}
	return queryExec(ctx, "k8s", strings.TrimSpace(in.Op), containercmd.K8sBinary, argv)
}
