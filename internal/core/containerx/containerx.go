// Package containerx 是控制台容器管理的 CP 侧编排。
//
// 只读查询经节点 container.docker.query / container.k8s.query 执行；命令白名单
// 在 internal/core/containercmd，CP 先校验一次，节点执行前再校验一次。
package containerx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"paw/internal/core/containercmd"
	"paw/internal/proto"
)

const (
	// QueryDeadline 是单次容器查询等待上限，必须大于节点的 kubectl request-timeout。
	QueryDeadline = 20 * time.Second
)

// Node 是节点任务通道，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

func nodeCall[T any](ctx context.Context, n Node, machineID, kind string, in any) (T, error) {
	var zero T
	if n == nil {
		return zero, errors.New("未配置节点通道")
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return zero, fmt.Errorf("构造请求失败: %w", err)
	}
	raw, err := n.Run(ctx, machineID, kind, payload, QueryDeadline)
	if err != nil {
		return zero, err
	}
	if _, pending := raw.(proto.Pending); pending {
		return zero, errors.New("节点未在超时内响应（离线？）")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return zero, errors.New("节点结果无法序列化")
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, errors.New("节点结果格式不对")
	}
	return out, nil
}

// DockerQuery 校验并下发 Docker 只读查询。
func DockerQuery(ctx context.Context, n Node, machineID string, in proto.ContainerDockerQueryIn) (proto.ContainerQueryOut, error) {
	if _, err := containercmd.DockerArgv(in); err != nil {
		return proto.ContainerQueryOut{}, err
	}
	return nodeCall[proto.ContainerQueryOut](ctx, n, machineID, "container.docker.query", in)
}

// K8sQuery 校验并下发 Kubernetes 只读查询。
func K8sQuery(ctx context.Context, n Node, machineID string, in proto.ContainerK8sQueryIn) (proto.ContainerQueryOut, error) {
	if _, err := containercmd.K8sArgv(in); err != nil {
		return proto.ContainerQueryOut{}, err
	}
	return nodeCall[proto.ContainerQueryOut](ctx, n, machineID, "container.k8s.query", in)
}
