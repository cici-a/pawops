// Package containercmd 是容器只读查询的命令白名单。
//
// 节点和 CP 共用同一套校验：入参只能是结构化 op + 受限字段，最终 argv 由
// 这里拼出来，绝不接收调用方传的命令字符串或任意参数。
//
// 只收录完全只读、不会进入交互/流式跟随、不会改主机状态的命令与参数。
package containercmd

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"paw/internal/proto"
)

const (
	DockerBinary = "docker"
	K8sBinary    = "kubectl"

	// LogTail 是日志查询固定输出的末尾行数。
	LogTail = 200
	// MaxOutput 是单次查询标准输出/错误各自保留的最大字节数，超出显式标记 Truncated。
	MaxOutput = 64 << 10
	// RequestTimeout 是 kubectl 请求超时参数，避免集群不可达时挂住。
	RequestTimeout = "5s"
)

var (
	dockerNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	k8sNameRE      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	k8sNamespace   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	k8sContainerRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// DockerOps 是 Docker 页签允许的只读操作。
var DockerOps = []string{
	"version", "info", "ps", "images", "logs", "stats", "network_ls", "volume_ls", "system_df",
}

// K8sOps 是 Kubernetes 页签允许的只读操作。
var K8sOps = []string{
	"version", "cluster_info", "get", "describe", "logs", "top_pods", "top_nodes", "api_resources", "current_context",
}

// K8sResources 是 get/describe 允许的资源名（小写，含常见缩写）。
// 明确不包含 secrets / configmaps / serviceaccounts 等可能承载敏感数据的资源。
var K8sResources = map[string]bool{
	"pods": true, "pod": true, "po": true,
	"services": true, "service": true, "svc": true,
	"deployments": true, "deployment": true, "deploy": true,
	"statefulsets": true, "statefulset": true, "sts": true,
	"daemonsets": true, "daemonset": true, "ds": true,
	"replicasets": true, "replicaset": true, "rs": true,
	"jobs": true, "job": true,
	"cronjobs": true, "cronjob": true, "cj": true,
	"nodes": true, "node": true, "no": true,
	"namespaces": true, "namespace": true, "ns": true,
	"events": true, "event": true, "ev": true,
	"ingresses": true, "ingress": true, "ing": true,
	"persistentvolumes": true, "persistentvolume": true, "pv": true,
	"persistentvolumeclaims": true, "persistentvolumeclaim": true, "pvc": true,
	"endpoints": true, "endpoint": true, "ep": true,
	"networkpolicies": true, "networkpolicy": true, "netpol": true,
	"horizontalpodautoscalers": true, "horizontalpodautoscaler": true, "hpa": true,
}

func validDockerName(s string) bool {
	return dockerNameRE.MatchString(s)
}

func validK8sName(s string) bool {
	return len(s) <= 253 && k8sNameRE.MatchString(s)
}

func validNamespace(s string) bool {
	return len(s) <= 63 && k8sNamespace.MatchString(s)
}

func validContainerName(s string) bool {
	return len(s) <= 63 && k8sContainerRE.MatchString(s)
}

// DockerArgv 校验 Docker 查询并返回不含可执行文件名的参数列表。
func DockerArgv(in proto.ContainerDockerQueryIn) ([]string, error) {
	op := strings.TrimSpace(in.Op)
	switch op {
	case "version":
		return []string{"version"}, nil
	case "info":
		return []string{"info"}, nil
	case "ps":
		return []string{"ps", "-a", "--no-trunc"}, nil
	case "images":
		return []string{"images"}, nil
	case "logs":
		c := strings.TrimSpace(in.Container)
		if c == "" {
			return nil, errors.New("logs 操作必须指定 container")
		}
		if !validDockerName(c) {
			return nil, errors.New("container 名称不合法")
		}
		return []string{"logs", "--tail", fmt.Sprintf("%d", LogTail), c}, nil
	case "stats":
		return []string{"stats", "--no-stream"}, nil
	case "network_ls":
		return []string{"network", "ls"}, nil
	case "volume_ls":
		return []string{"volume", "ls"}, nil
	case "system_df":
		return []string{"system", "df"}, nil
	default:
		return nil, fmt.Errorf("不支持的 Docker 查询操作: %q", in.Op)
	}
}

// K8sArgv 校验 Kubernetes 查询并返回不含可执行文件名的参数列表。
func K8sArgv(in proto.ContainerK8sQueryIn) ([]string, error) {
	op := strings.TrimSpace(in.Op)
	base := []string{"--request-timeout=" + RequestTimeout}
	ns := strings.TrimSpace(in.Namespace)
	if ns != "" && !validNamespace(ns) {
		return nil, errors.New("namespace 不合法")
	}
	resource := strings.ToLower(strings.TrimSpace(in.Resource))
	name := strings.TrimSpace(in.Name)
	if name != "" && !validK8sName(name) {
		return nil, errors.New("资源名称不合法")
	}
	args := append([]string{}, base...)
	switch op {
	case "version":
		return append(args, "version", "--client"), nil
	case "cluster_info":
		return append(args, "cluster-info"), nil
	case "get":
		if !K8sResources[resource] {
			return nil, fmt.Errorf("不允许查询的资源: %q", in.Resource)
		}
		if in.AllNamespaces && ns != "" {
			return nil, errors.New("namespace 与 allNamespaces 不能同时指定")
		}
		args = append(args, "get", resource)
		if name != "" {
			args = append(args, name)
		}
		if in.AllNamespaces {
			args = append(args, "-A")
		} else if ns != "" {
			args = append(args, "-n", ns)
		}
		return args, nil
	case "describe":
		if !K8sResources[resource] {
			return nil, fmt.Errorf("不允许查询的资源: %q", in.Resource)
		}
		if name == "" {
			return nil, errors.New("describe 操作必须指定 name")
		}
		args = append(args, "describe", resource, name)
		if ns != "" {
			args = append(args, "-n", ns)
		}
		return args, nil
	case "logs":
		pod := strings.TrimSpace(in.Pod)
		if pod == "" {
			return nil, errors.New("logs 操作必须指定 pod")
		}
		if !validK8sName(pod) {
			return nil, errors.New("pod 名称不合法")
		}
		args = append(args, "logs", pod, fmt.Sprintf("--tail=%d", LogTail))
		if c := strings.TrimSpace(in.ContainerName); c != "" {
			if !validContainerName(c) {
				return nil, errors.New("containerName 不合法")
			}
			args = append(args, "-c", c)
		}
		if ns != "" {
			args = append(args, "-n", ns)
		}
		return args, nil
	case "top_pods":
		if in.AllNamespaces && ns != "" {
			return nil, errors.New("namespace 与 allNamespaces 不能同时指定")
		}
		args = append(args, "top", "pods")
		if in.AllNamespaces {
			args = append(args, "-A")
		} else if ns != "" {
			args = append(args, "-n", ns)
		}
		return args, nil
	case "top_nodes":
		return append(args, "top", "nodes"), nil
	case "api_resources":
		return append(args, "api-resources"), nil
	case "current_context":
		return append(args, "config", "current-context"), nil
	default:
		return nil, fmt.Errorf("不支持的 Kubernetes 查询操作: %q", in.Op)
	}
}
