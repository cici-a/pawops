package web

import (
	"context"
	"time"

	"paw/internal/core/dispatch"
)

// auditWrite 记录控制台管理写操作。TokenID 固定为 console，表示不是 MCP token
// 发起的调用；写审计失败由调用方决定是否中断操作（执行前 started 失败必须中断）。
func (c *Console) auditWrite(ctx context.Context, tool, machineID, summary, code string) error {
	actor := c.user
	if id, ok := ctx.Value(identityKey{}).(identity); ok && id.UserID != "" {
		actor = id.UserID
	}
	return c.st.InsertAudit(ctx, dispatch.AuditEntry{
		At:            time.Now(),
		ActorUserID:   actor,
		TokenID:       "console",
		MachineID:     machineID,
		Module:        "console",
		Tool:          tool,
		ParamsSummary: summary,
		ResultCode:    code,
	})
}
