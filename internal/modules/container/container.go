// Package container 把控制台"容器管理"页的 Docker / Kubernetes 只读查询
// 暴露成 MCP 工具。
//
// 两个工具都是只读查询，免审批；前提是目标主机已经由客户端定时探测打上对应
// 标签（container.docker / container.k8s），并且 pawd 上报了 container 能力。
// 查询参数由 internal/core/containercmd 白名单校验，不接受命令字符串；日志
// 固定末尾 200 行，Kubernetes 资源白名单排除 secrets/configmaps 等敏感资源。
//
// 容器管理目前没有写操作，因此本模块不声明非查询工具；将来若暴露写操作，
// 必须是非只读、Destructive、恒需人工审批，并单独评审白名单。
package container

import (
	"context"
	"errors"
	"time"

	"paw/internal/core/containercmd"
	"paw/internal/core/containerx"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀、模块名和节点能力名（来自 container.* handler）。
const Name = "container"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"docker_query", "k8s_query"}

// Node 是节点调用接口，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// TagStore 读取服务端保存的主机标签（machine_tags 表）。
type TagStore interface {
	MachineHasTag(ctx context.Context, machineID, tag string) (bool, error)
}

var (
	node Node
	tags TagStore
)

// Configure 注入节点通道与标签存储。WireRuntime 阶段调用。
func Configure(st TagStore, n Node) {
	tags = st
	node = n
}

var errNoNode = errors.New("container 模块未配置节点通道：cmd 启动时忘了调用 container.Configure")

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "container.docker.query",
		SubPerm:     "docker_query",
		Description: "在带 container.docker 标签的主机上执行 Docker 只读查询。op 只能是 version/info/ps/images/logs/stats/network_ls/volume_ls/system_df；logs 固定返回末尾 200 行，不接受命令字符串或任意参数。只读，免审批；需要 token 勾选 container.docker_query。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    chain(checkCapability, checkTag(proto.TagContainerDocker), checkDockerArgs),
	}, dockerQuery)

	module.AddTool(m, module.Tool{
		Name:        "container.k8s.query",
		SubPerm:     "k8s_query",
		Description: "在带 container.k8s 标签（kubectl 可用且集群连通）的主机上执行 Kubernetes 只读查询。op 只能是 version/cluster_info/get/describe/logs/top_pods/top_nodes/api_resources/current_context；get/describe 只允许 pods/services/deployments/nodes 等白名单资源，禁止 secrets/configmaps；logs 固定末尾 200 行，不接受命令字符串。只读，免审批；需要 token 勾选 container.k8s_query。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    chain(checkCapability, checkTag(proto.TagContainerK8s), checkK8sArgs),
	}, k8sQuery)

	module.Register(m)
}

// ── 入参出参 ──────────────────────────────

type DockerQueryIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Op        string `json:"op" jsonschema:"查询操作：version / info / ps / images / logs / stats / network_ls / volume_ls / system_df"`
	Container string `json:"container,omitempty" jsonschema:"容器名或 ID，仅 logs 操作需要"`
}

type K8sQueryIn struct {
	MachineID     string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Op            string `json:"op" jsonschema:"查询操作：version / cluster_info / get / describe / logs / top_pods / top_nodes / api_resources / current_context"`
	Resource      string `json:"resource,omitempty" jsonschema:"资源名，get/describe 用，如 pods / deployments / nodes；禁止 secrets/configmaps"`
	Name          string `json:"name,omitempty" jsonschema:"资源名称，describe 必填，get 可选"`
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace；不填且 allNamespaces=false 表示默认 namespace"`
	AllNamespaces bool   `json:"allNamespaces,omitempty" jsonschema:"是否查询所有 namespace（get/top_pods 可用）"`
	Pod           string `json:"pod,omitempty" jsonschema:"Pod 名称，logs 必填"`
	ContainerName string `json:"containerName,omitempty" jsonschema:"容器名，logs 可选"`
}

// DockerQueryOut 在节点结果外带上 machineId，方便调用方直接确认目标。
type DockerQueryOut struct {
	MachineID string `json:"machineId"`
	proto.ContainerQueryOut
}

type K8sQueryOut struct {
	MachineID string `json:"machineId"`
	proto.ContainerQueryOut
}

// ── 预检 ──────────────────────────────────

func chain(fs ...func(context.Context, *module.Call, any) error) func(context.Context, *module.Call, any) error {
	return func(ctx context.Context, c *module.Call, in any) error {
		for _, f := range fs {
			if f == nil {
				continue
			}
			if err := f(ctx, c, in); err != nil {
				return err
			}
		}
		return nil
	}
}

func checkCapability(_ context.Context, c *module.Call, _ any) error {
	for _, cap := range c.Capabilities {
		if cap == Name {
			return nil
		}
	}
	return module.Deny(module.DenyCapability,
		"目标机没有上报 container 能力，先在 pawd 启用容器模块",
		"节点能力清单里没有 container")
}

func checkTag(tag string) func(context.Context, *module.Call, any) error {
	return func(ctx context.Context, c *module.Call, _ any) error {
		if tags == nil {
			return errors.New("container 模块未配置标签存储")
		}
		has, err := tags.MachineHasTag(ctx, c.MachineID, tag)
		if err != nil {
			return err
		}
		if !has {
			return module.Deny(module.DenyWhitelist,
				"目标主机没有 "+tag+" 标签，等待客户端探测上报后再试",
				"machine_tags 缺 "+tag+"，machine="+c.MachineID)
		}
		return nil
	}
}

func checkDockerArgs(_ context.Context, _ *module.Call, in any) error {
	v, ok := in.(DockerQueryIn)
	if !ok {
		return module.Deny(module.DenyWhitelist, "无法解析容器查询入参", "未知入参类型")
	}
	if _, err := containercmd.DockerArgv(proto.ContainerDockerQueryIn{Op: v.Op, Container: v.Container}); err != nil {
		return module.Deny(module.DenyWhitelist, err.Error(), "容器查询参数不在白名单")
	}
	return nil
}

func checkK8sArgs(_ context.Context, _ *module.Call, in any) error {
	v, ok := in.(K8sQueryIn)
	if !ok {
		return module.Deny(module.DenyWhitelist, "无法解析容器查询入参", "未知入参类型")
	}
	if _, err := containercmd.K8sArgv(proto.ContainerK8sQueryIn{
		Op: v.Op, Resource: v.Resource, Name: v.Name, Namespace: v.Namespace,
		AllNamespaces: v.AllNamespaces, Pod: v.Pod, ContainerName: v.ContainerName,
	}); err != nil {
		return module.Deny(module.DenyWhitelist, err.Error(), "Kubernetes 查询参数不在白名单")
	}
	return nil
}

// ── 实现 ──────────────────────────────────

func dockerQuery(ctx context.Context, c *module.Call, in DockerQueryIn) (DockerQueryOut, error) {
	if node == nil {
		return DockerQueryOut{}, errNoNode
	}
	out, err := containerx.DockerQuery(ctx, node, c.MachineID, proto.ContainerDockerQueryIn{
		Op: in.Op, Container: in.Container,
	})
	if err != nil {
		return DockerQueryOut{}, err
	}
	return DockerQueryOut{MachineID: c.MachineID, ContainerQueryOut: out}, nil
}

func k8sQuery(ctx context.Context, c *module.Call, in K8sQueryIn) (K8sQueryOut, error) {
	if node == nil {
		return K8sQueryOut{}, errNoNode
	}
	out, err := containerx.K8sQuery(ctx, node, c.MachineID, proto.ContainerK8sQueryIn{
		Op: in.Op, Resource: in.Resource, Name: in.Name, Namespace: in.Namespace,
		AllNamespaces: in.AllNamespaces, Pod: in.Pod, ContainerName: in.ContainerName,
	})
	if err != nil {
		return K8sQueryOut{}, err
	}
	return K8sQueryOut{MachineID: c.MachineID, ContainerQueryOut: out}, nil
}
