package proto

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// 容器管理：服务端标签与节点查询协议。
//
// 标签由客户端定时探测后通过心跳上报，权威数据保存在 CP 的 machine_tags 表。
// 这里只接受预定义标签名，避免 agent 上报任意标签污染主机筛选。

const (
	TagContainerDocker = "container.docker"
	TagContainerK8s    = "container.k8s"

	maxTagDetailBytes = 2048
)

var allowedMachineTags = map[string]bool{
	TagContainerDocker: true,
	TagContainerK8s:    true,
}

// MachineTag 是心跳上报的一条主机标签。Detail 是 JSON 文本，记录版本、检查时间、失败原因等。
type MachineTag struct {
	Tag    string `json:"tag"`
	Detail string `json:"detail,omitempty"`
}

// NormalizeMachineTags 校验并规范化心跳上报的标签：只允许预定义标签名，去重，detail 必须是合法 JSON 且不超长。
func NormalizeMachineTags(in []MachineTag) ([]MachineTag, error) {
	seen := map[string]bool{}
	out := make([]MachineTag, 0, len(in))
	for _, t := range in {
		tag := strings.TrimSpace(t.Tag)
		if !allowedMachineTags[tag] {
			return nil, fmt.Errorf("未知的主机标签: %q", t.Tag)
		}
		if seen[tag] {
			continue
		}
		seen[tag] = true
		detail := strings.TrimSpace(t.Detail)
		if detail == "" {
			detail = "{}"
		}
		if len(detail) > maxTagDetailBytes {
			return nil, fmt.Errorf("标签 %s 的 detail 过大（%d 字节）", tag, len(detail))
		}
		var v any
		if err := json.Unmarshal([]byte(detail), &v); err != nil {
			return nil, errors.New("标签 " + tag + " 的 detail 不是合法 JSON")
		}
		out = append(out, MachineTag{Tag: tag, Detail: detail})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out, nil
}

// ContainerDockerQueryIn 是节点 container.docker.query 的载荷。
//
// 只接受结构化操作名与受限参数，绝不接受命令字符串；具体允许的 op 与参数由
// internal/core/containercmd 白名单校验。
type ContainerDockerQueryIn struct {
	Op        string `json:"op"`
	Container string `json:"container,omitempty"`
}

// ContainerK8sQueryIn 是节点 container.k8s.query 的载荷。
type ContainerK8sQueryIn struct {
	Op            string `json:"op"`
	Resource      string `json:"resource,omitempty"`
	Name          string `json:"name,omitempty"`
	Namespace     string `json:"namespace,omitempty"`
	AllNamespaces bool   `json:"allNamespaces,omitempty"`
	Pod           string `json:"pod,omitempty"`
	ContainerName string `json:"containerName,omitempty"`
}

// ContainerQueryOut 是节点容器查询结果。输出超过上限时 Truncated=true。
type ContainerQueryOut struct {
	Kind       string   `json:"kind"`
	Op         string   `json:"op"`
	Command    []string `json:"command"`
	Stdout     string   `json:"stdout"`
	Stderr     string   `json:"stderr"`
	ExitCode   int      `json:"exitCode"`
	Truncated  bool     `json:"truncated"`
	TimedOut   bool     `json:"timedOut"`
	DurationMs int64    `json:"durationMs"`
	At         string   `json:"at"`
}
