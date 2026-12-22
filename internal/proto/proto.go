// Package proto 是 CP 与 agent 之间的线协议。
//
// 单独成包是为了让两侧引用同一组类型——各写一份结构体，字段名迟早分叉，
// 而这种分叉在 JSON 里不会编译报错，只会在运行时静默丢字段。
package proto

import (
	"encoding/json"
	"time"
)

// 端点路径。CP 与 agent 都从这里取，不各写字符串。
const (
	PathEnroll    = "/v1/enroll"
	PathPoll      = "/v1/poll"
	PathResult    = "/v1/result"
	PathHeartbeat = "/v1/heartbeat"
)

// 任务状态。
const (
	TaskPending = "pending"
	TaskRunning = "running"
	TaskDone    = "done"
	TaskFailed  = "failed"
	TaskExpired = "expired"
)

// EnrollRequest 是 agent 首次注册的请求体。凭据放在 body 里，不用 Authorization
// 头——那时候还没有 secret。
type EnrollRequest struct {
	EnrollToken  string   `json:"enrollToken"`
	MachineID    string   `json:"machineId"`
	Platform     string   `json:"platform"`
	AgentVersion string   `json:"agentVersion"`
	Capabilities []string `json:"capabilities"`
}

// EnrollResponse 返回长期 secret。**明文只出现这一次**，CP 只存 hash。
type EnrollResponse struct {
	MachineID         string `json:"machineId"`
	Secret            string `json:"secret"`
	HeartbeatInterval string `json:"heartbeatInterval"`
}

// Task 是下发给节点的一次调用。
type Task struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Payload    json.RawMessage `json:"payload"`
	DeadlineAt string          `json:"deadlineAt"`
}

// PollResponse 是长轮询的响应。没有任务时返回 204，不带 body。
type PollResponse struct {
	Task *Task `json:"task,omitempty"`
}

// ResultRequest 是节点回报的任务结果。
//
// Truncated 与 NextCursor 单独放在外层，不塞进 Result：节点执行完工具后知道
// 自己有没有截断，dispatch 需要靠这两个字段决定 Result.Truncated。塞进 Result
// 的话 CP 侧只能解析 JSON 猜字段名，猜错就静默丢失截断信息。
type ResultRequest struct {
	TaskID     string          `json:"taskId"`
	State      string          `json:"state"` // done / failed
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
	Truncated  bool            `json:"truncated,omitempty"`
	NextCursor string          `json:"nextCursor,omitempty"`
}

// HeartbeatRequest 同时承担白名单确认：appliedVersion 是节点上已生效的版本。
type HeartbeatRequest struct {
	AgentVersion   string   `json:"agentVersion"`
	Capabilities   []string `json:"capabilities"`
	AppliedVersion int      `json:"appliedVersion"`
	// HostIP 是节点与 CP 通信时用的源地址。多网卡时由节点的路由选出来，
	// 不是随便取第一块网卡。空表示节点没算出来（老版本）。
	HostIP string `json:"hostIp,omitempty"`
	// Tags 是节点上报的主机标签（目前只有容器探测标签）。nil 表示老版本
	// 不上报，服务端保留已有标签；非 nil 空数组表示显式清空。
	Tags *[]MachineTag `json:"tags,omitempty"`
}

// HeartbeatResponse 在节点版本落后时带回完整白名单。
//
// 只带回"要不要更新"，不回 ack：节点应用后，下一次心跳的 appliedVersion 就是
// 确认。所以"已生效"最多滞后一个心跳周期，界面上必须按 applied_version 显示，
// 不能按 whitelist_version 显示。
type HeartbeatResponse struct {
	WhitelistVersion int                `json:"whitelistVersion"`
	Whitelist        *WhitelistEnvelope `json:"whitelist,omitempty"`
}

// WhitelistEnvelope 带上版本号，避免节点把旧响应当成新配置。
type WhitelistEnvelope struct {
	Version int               `json:"version"`
	Read    []string          `json:"read"`
	Write   []string          `json:"write"`
	Exec    []string          `json:"exec"`
	Deny    []string          `json:"deny"`
	Script  string            `json:"scriptDir"`
	Extra   map[string]string `json:"extra,omitempty"`
}

// Pending 是"任务已下发但还没回来"的结果。
//
// 它**不是错误**：等待超时返回它，调用方用 task.get 轮询。报成错误会让用户
// 以为节点没执行，而节点可能已经执行了——那是安全相关的问题。
type Pending struct {
	TaskID string `json:"taskId"`
	State  string `json:"state"`
}

// HeartbeatIntervalOrDefault 解析心跳间隔，坏值退回默认。
func HeartbeatIntervalOrDefault(s string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}
