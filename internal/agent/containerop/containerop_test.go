package containerop

import (
	"context"
	"errors"
	"strings"
	"testing"

	"paw/internal/proto"
)

func stubRunner(t *testing.T, present map[string]bool, fn func(name string, args []string) cmdResult) {
	t.Helper()
	oldLook, oldRun := lookPathFn, runCmdFn
	t.Cleanup(func() { lookPathFn, runCmdFn = oldLook, oldRun })
	lookPathFn = func(name string) (string, error) {
		if present[name] {
			return name, nil
		}
		return "", errors.New("not found")
	}
	runCmdFn = func(ctx context.Context, name string, args ...string) cmdResult {
		return fn(name, args)
	}
}

func TestProbeRequiresDockerAndK8sConnectivity(t *testing.T) {
	stubRunner(t, map[string]bool{"docker": true, "kubectl": true}, func(name string, args []string) cmdResult {
		key := name + " " + strings.Join(args, " ")
		switch {
		case strings.HasPrefix(key, "docker info"):
			return cmdResult{Stdout: "24.0.7\n"}
		case key == "kubectl version --client":
			return cmdResult{Stdout: "Client Version: v1.30.0\nKustomize Version: v5.0.0"}
		case strings.HasPrefix(key, "kubectl cluster-info"):
			return cmdResult{Stdout: "Kubernetes control plane is running at https://10.0.0.1:6443"}
		default:
			t.Errorf("意外命令: %s", key)
			return cmdResult{ExitCode: 1}
		}
	})
	results := Probe(context.Background())
	if len(results) != 2 {
		t.Fatalf("探测结果数量不对: %+v", results)
	}
	for _, r := range results {
		if !r.OK || !r.Present || r.Version == "" {
			t.Errorf("应当探测成功: %+v", r)
		}
	}
	tags := Tags(results)
	if len(tags) != 2 {
		t.Fatalf("应当生成 2 个标签: %+v", tags)
	}
	if tags[0].Tag != proto.TagContainerDocker || tags[1].Tag != proto.TagContainerK8s {
		t.Errorf("标签名不对: %+v", tags)
	}
	if !strings.Contains(tags[0].Detail, `"version":"24.0.7"`) {
		t.Errorf("docker detail 不对: %s", tags[0].Detail)
	}
}

func TestProbeNoPermissionOrClusterDownGivesNoTag(t *testing.T) {
	stubRunner(t, map[string]bool{"docker": true, "kubectl": true}, func(name string, args []string) cmdResult {
		key := name + " " + strings.Join(args, " ")
		if strings.HasPrefix(key, "docker info") {
			return cmdResult{ExitCode: 1, Stderr: "permission denied while trying to connect to the Docker daemon socket"}
		}
		if key == "kubectl version --client" {
			return cmdResult{Stdout: "Client Version: v1.30.0"}
		}
		if strings.HasPrefix(key, "kubectl cluster-info") {
			return cmdResult{ExitCode: 1, Stderr: "The connection to the server 127.0.0.1:6443 was refused"}
		}
		return cmdResult{ExitCode: 1}
	})
	results := Probe(context.Background())
	for _, r := range results {
		if r.OK {
			t.Errorf("不应探测成功: %+v", r)
		}
		if !r.Present {
			t.Errorf("命令存在时 Present 应为 true: %+v", r)
		}
	}
	if tags := Tags(results); len(tags) != 0 {
		t.Errorf("失败时不应生成标签: %+v", tags)
	}
}

func TestProbeMissingCommands(t *testing.T) {
	stubRunner(t, map[string]bool{}, func(name string, args []string) cmdResult {
		t.Errorf("命令不存在时不应执行: %s %v", name, args)
		return cmdResult{ExitCode: 1}
	})
	results := Probe(context.Background())
	for _, r := range results {
		if r.Present || r.OK {
			t.Errorf("命令不存在时不应 Present/OK: %+v", r)
		}
	}
	if tags := Tags(results); len(tags) != 0 {
		t.Errorf("命令不存在时不应生成标签: %+v", tags)
	}
}

func TestQueryBuildsFixedArgvAndTail200(t *testing.T) {
	var gotName string
	var gotArgs []string
	stubRunner(t, map[string]bool{"docker": true, "kubectl": true}, func(name string, args []string) cmdResult {
		gotName, gotArgs = name, append([]string(nil), args...)
		return cmdResult{Stdout: "ok"}
	})
	out, err := DockerQuery(context.Background(), proto.ContainerDockerQueryIn{Op: "logs", Container: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	if gotName != "docker" || strings.Join(gotArgs, " ") != "logs --tail 200 app-1" {
		t.Errorf("docker argv 不对: %s %v", gotName, gotArgs)
	}
	if strings.Join(out.Command, " ") != "docker logs --tail 200 app-1" {
		t.Errorf("返回命令不对: %v", out.Command)
	}
	out, err = K8sQuery(context.Background(), proto.ContainerK8sQueryIn{Op: "logs", Pod: "web-1", Namespace: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if gotName != "kubectl" || strings.Join(gotArgs, " ") != "--request-timeout=5s logs web-1 --tail=200 -n prod" {
		t.Errorf("kubectl argv 不对: %s %v", gotName, gotArgs)
	}
	if !strings.Contains(strings.Join(out.Command, " "), "--tail=200") {
		t.Errorf("kubectl 命令应固定 200 行: %v", out.Command)
	}
	if _, err := DockerQuery(context.Background(), proto.ContainerDockerQueryIn{Op: "rm"}); err == nil {
		t.Error("写操作应被拒绝")
	}
}
