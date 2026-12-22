package store

import (
	"context"
	"testing"
	"time"

	"paw/internal/core/dispatch"
	"paw/internal/module"
)

func TestInsertAuditRoundTrip(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	in := dispatch.AuditEntry{
		At:            time.Now(),
		ActorUserID:   "u1",
		TokenID:       "t1",
		MachineID:     "10.0.0.1",
		Module:        "fs",
		Tool:          "fs.read",
		ParamsSummary: `{"path":"/var/log/a"}`,
		ResultCode:    "ok",
		Duration:      12 * time.Millisecond,
		BytesOut:      64,
	}
	if err := s.InsertAudit(ctx, in); err != nil {
		t.Fatalf("InsertAudit 失败: %v", err)
	}

	if n, err := s.AuditCount(ctx); err != nil || n != 1 {
		t.Fatalf("应当有 1 条审计: n=%d err=%v", n, err)
	}

	got, err := s.RecentAudit(ctx, 10)
	if err != nil {
		t.Fatalf("RecentAudit 失败: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("应当取到 1 条，实际 %d", len(got))
	}

	e := got[0]
	if e.Tool != "fs.read" || e.Module != "fs" || e.MachineID != "10.0.0.1" {
		t.Errorf("字段不对: %+v", e)
	}
	if e.DenyLayer != "" {
		t.Errorf("成功调用不该有 deny_layer，实际 %q", e.DenyLayer)
	}
	if e.Duration != 12*time.Millisecond {
		t.Errorf("Duration = %v, 期望 12ms", e.Duration)
	}
}

func TestInsertAuditWithDenyLayer(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	in := dispatch.AuditEntry{
		At:          time.Now(),
		ActorUserID: "u1",
		TokenID:     "t1",
		Module:      "exec",
		Tool:        "exec.run",
		ResultCode:  "denied",
		DenyLayer:   module.DenyWhitelist,
	}
	if err := s.InsertAudit(ctx, in); err != nil {
		t.Fatalf("InsertAudit 失败: %v", err)
	}

	got, _ := s.RecentAudit(ctx, 1)
	if len(got) != 1 {
		t.Fatalf("应当取到 1 条，实际 %d", len(got))
	}
	if got[0].DenyLayer != module.DenyWhitelist {
		t.Errorf("DenyLayer = %q, 期望 %q", got[0].DenyLayer, module.DenyWhitelist)
	}
	if got[0].MachineID != "" {
		t.Errorf("没机器时不该有值，实际 %q", got[0].MachineID)
	}
}

func TestRecentAuditIsNewestFirst(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	for _, tool := range []string{"fs.read", "fs.list", "fs.tail"} {
		if err := s.InsertAudit(ctx, dispatch.AuditEntry{
			At:          time.Now(),
			ActorUserID: "u1",
			TokenID:     "t1",
			Module:      "fs",
			Tool:        tool,
			ResultCode:  "ok",
		}); err != nil {
			t.Fatalf("InsertAudit 失败: %v", err)
		}
	}

	got, err := s.RecentAudit(ctx, 2)
	if err != nil {
		t.Fatalf("RecentAudit 失败: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("limit 2 应当取到 2 条，实际 %d", len(got))
	}
	if got[0].Tool != "fs.tail" {
		t.Errorf("应当最新的在前，实际第一条是 %q", got[0].Tool)
	}
}
