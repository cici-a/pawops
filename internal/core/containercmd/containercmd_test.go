package containercmd

import (
	"strings"
	"testing"

	"paw/internal/proto"
)

func TestDockerArgvSafeCatalog(t *testing.T) {
	cases := []struct {
		in   proto.ContainerDockerQueryIn
		want string
	}{
		{proto.ContainerDockerQueryIn{Op: "version"}, "version"},
		{proto.ContainerDockerQueryIn{Op: "ps"}, "ps -a --no-trunc"},
		{proto.ContainerDockerQueryIn{Op: "logs", Container: "app-1"}, "logs --tail 200 app-1"},
		{proto.ContainerDockerQueryIn{Op: "stats"}, "stats --no-stream"},
		{proto.ContainerDockerQueryIn{Op: "network_ls"}, "network ls"},
		{proto.ContainerDockerQueryIn{Op: "volume_ls"}, "volume ls"},
		{proto.ContainerDockerQueryIn{Op: "system_df"}, "system df"},
	}
	for _, c := range cases {
		argv, err := DockerArgv(c.in)
		if err != nil {
			t.Errorf("%+v 应当允许: %v", c.in, err)
			continue
		}
		if got := strings.Join(argv, " "); got != c.want {
			t.Errorf("%+v argv = %q，期望 %q", c.in, got, c.want)
		}
	}
	for _, bad := range []proto.ContainerDockerQueryIn{
		{Op: "exec", Container: "app"},
		{Op: "run"},
		{Op: "rm"},
		{Op: "logs"},
		{Op: "logs", Container: "app;rm -rf /"},
		{Op: "logs", Container: "app\n-x"},
	} {
		if _, err := DockerArgv(bad); err == nil {
			t.Errorf("%+v 应当被拒绝", bad)
		}
	}
}

func TestK8sArgvSafeCatalog(t *testing.T) {
	argv, err := K8sArgv(proto.ContainerK8sQueryIn{Op: "get", Resource: "pods", Namespace: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "--request-timeout=5s get pods -n default" {
		t.Errorf("get argv = %q", got)
	}
	argv, err = K8sArgv(proto.ContainerK8sQueryIn{Op: "get", Resource: "deployments", AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "--request-timeout=5s get deployments -A" {
		t.Errorf("get -A argv = %q", got)
	}
	argv, err = K8sArgv(proto.ContainerK8sQueryIn{Op: "logs", Pod: "web-1", Namespace: "prod", ContainerName: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "--request-timeout=5s logs web-1 --tail=200 -c app -n prod" {
		t.Errorf("logs argv = %q", got)
	}
	argv, err = K8sArgv(proto.ContainerK8sQueryIn{Op: "describe", Resource: "nodes", Name: "node-1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "--request-timeout=5s describe nodes node-1" {
		t.Errorf("describe argv = %q", got)
	}
	for _, bad := range []proto.ContainerK8sQueryIn{
		{Op: "get", Resource: "secrets"},
		{Op: "get", Resource: "configmaps"},
		{Op: "get", Resource: "pods", Namespace: "default", AllNamespaces: true},
		{Op: "get", Resource: "pods;rm"},
		{Op: "describe", Resource: "pods"},
		{Op: "logs"},
		{Op: "logs", Pod: "bad pod"},
		{Op: "apply", Resource: "pods"},
		{Op: "exec", Pod: "p"},
		{Op: "get", Resource: "pods", Namespace: "Bad_NS"},
	} {
		if _, err := K8sArgv(bad); err == nil {
			t.Errorf("%+v 应当被拒绝", bad)
		}
	}
}
