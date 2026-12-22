package module

import "errors"

// DenyLayer 说明这次调用是被哪一层挡下的。
//
// 分类不是为了好看：界面上的可达矩阵、以及"为什么不让做"的回答，全靠它。
// 用字符串拼报错做不到这件事。
type DenyLayer string

const (
	DenyScope      DenyLayer = "scope"      // token 没勾这个子权限
	DenyUser       DenyLayer = "user"       // 用户权限上限不含
	DenyWhitelist  DenyLayer = "whitelist"  // 目标机白名单不含
	DenyCapability DenyLayer = "capability" // 目标机 agent 无此能力
	DenyApproval   DenyLayer = "approval"   // 审批未通过 / 已过期 / 已用过
	DenyNode       DenyLayer = "node"       // 节点侧二次校验拒绝
	DenyRate       DenyLayer = "rate"       // 节流
)

// DenyError 是一次拒绝。
//
// Detail 进审计，可以写具体路径、具体白名单项；Public 回给调用方，只能写
// "哪一层拒的、怎么解决"，不许回显白名单全量内容——低权限 token 不该看到
// 别人机器的配置。
type DenyError struct {
	Layer  DenyLayer
	Detail string
	Public string
}

func (e *DenyError) Error() string {
	if e.Detail != "" {
		return string(e.Layer) + ": " + e.Detail
	}
	if e.Public != "" {
		return string(e.Layer) + ": " + e.Public
	}
	return string(e.Layer)
}

// Deny 构造一条拒绝。
func Deny(layer DenyLayer, public, detail string) *DenyError {
	return &DenyError{Layer: layer, Public: public, Detail: detail}
}

// As 把任意 error 还原成 *DenyError，用于在 dispatch 里取出拒绝层。
func As(err error) (*DenyError, bool) {
	var d *DenyError
	if errors.As(err, &d) {
		return d, true
	}
	return nil, false
}
