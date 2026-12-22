package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"paw/internal/core/approval"
	"paw/internal/core/dispatch"
)

func TestDigestFromArgsRedactsContentAndSecrets(t *testing.T) {
	d := digestFromArgs("be.file.upload", []byte(`{
		"machineId":"m1","path":"/opt/app","fileName":"app.jar",
		"content":"QUJDREVGRw==","password":"hunter2","token":"paw_secret"
	}`))
	if d.Action != "单文件上线" {
		t.Errorf("动作不对: %q", d.Action)
	}
	if d.Target != "/opt/app/app.jar" {
		t.Errorf("目标不对: %q", d.Target)
	}
	if !strings.Contains(d.SummaryText, "单文件上线") || !strings.Contains(d.SummaryText, "/opt/app/app.jar") {
		t.Errorf("摘要不对: %q", d.SummaryText)
	}
	b, _ := json.Marshal(d.Params)
	s := string(b)
	if strings.Contains(s, "QUJDREVGRw") || strings.Contains(s, "hunter2") || strings.Contains(s, "paw_secret") {
		t.Errorf("脱敏不完整: %s", s)
	}
	if !strings.Contains(s, "已省略") {
		t.Errorf("content 应显示省略说明: %s", s)
	}
	if _, ok := d.Params["machineId"]; ok {
		t.Errorf("copy params 不应重复 machineId: %s", s)
	}
}

func TestDigestDirAndScriptTargets(t *testing.T) {
	d := digestFromArgs("be.dir.upload", []byte(`{"machineId":"m1","path":"/opt/web","dir":"dist","zipName":"v1.zip","content":"UEsDBAo="}`))
	if d.Target != "/opt/web/dist" || !strings.Contains(d.SummaryText, "zipName=v1.zip") {
		t.Errorf("目录上线摘要不对: %+v", d)
	}
	s := digestFromArgs("script.cron.run", []byte(`{"machineId":"m1","scriptPath":"/srv/a.sh","args":"x y"}`))
	if s.Target != "/srv/a.sh" || !strings.Contains(s.SummaryText, "args=x y") {
		t.Errorf("脚本摘要不对: %+v", s)
	}
}

func TestConsoleApprovalsSummaryRedactsContent(t *testing.T) {
	c, _, h := consoleRig(t)
	ctx := context.Background()
	id, err := c.approvals.Create(ctx, approval.Request{
		TokenID:   "tok_1",
		UserID:    "alice",
		MachineID: "m1",
		Tool:      "be.file.upload",
		Args:      []byte(`{"machineId":"m1","path":"/opt/app","fileName":"app.jar","content":"QUJDREVGRw=="}`),
		TTL:       time.Hour,
	})
	if err != nil {
		t.Fatalf("Create 审批单失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/approvals", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("审批接口应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []approvalRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("解析审批响应失败: %v (%s)", err, w.Body.String())
	}
	if len(rows) != 1 {
		t.Fatalf("应当 1 条审批，实际 %d", len(rows))
	}
	r := rows[0]
	if r.ID != id || r.Action != "单文件上线" || r.Target != "/opt/app/app.jar" {
		t.Errorf("审批摘要字段不对: %+v", r)
	}
	if strings.Contains(r.Args, "QUJDREVGRw") || strings.Contains(r.CopyText, "QUJDREVGRw") {
		t.Errorf("审批响应仍含 base64 内容: args=%s copy=%s", r.Args, r.CopyText)
	}
	var p copyPayload
	if err := json.Unmarshal([]byte(r.CopyText), &p); err != nil {
		t.Fatalf("copyText 不是合法 JSON: %v (%s)", err, r.CopyText)
	}
	if p.Action != "单文件上线" || p.Tool != "be.file.upload" || p.Target != "/opt/app/app.jar" ||
		p.State != "pending" || p.Result != "待审批" || p.ApprovalID != id || p.Time == "" {
		t.Errorf("copyPayload 字段不对: %+v", p)
	}
	if p.Machine.ID != "m1" {
		t.Errorf("machine 不对: %+v", p.Machine)
	}
	if !strings.Contains(r.CopyText, "已省略") {
		t.Errorf("copyText 应包含内容省略说明: %s", r.CopyText)
	}
}

func TestConsoleEventsSummaryAndExecuteLink(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	approvalID, err := c.approvals.Create(ctx, approval.Request{
		TokenID:   "tok_1",
		UserID:    "alice",
		MachineID: "m1",
		Tool:      "be.file.upload",
		Args:      []byte(`{"machineId":"m1","path":"/opt/app","fileName":"app.jar","content":"QUJDREVGRw=="}`),
		TTL:       time.Hour,
	})
	if err != nil {
		t.Fatalf("Create 审批单失败: %v", err)
	}
	if err := st.InsertAudit(ctx, dispatch.AuditEntry{
		At:            time.Date(2026, 12, 17, 3, 30, 5, 0, time.UTC),
		ActorUserID:   "alice",
		TokenID:       "tok_1",
		MachineID:     "m1",
		Module:        "operation",
		Tool:          "operation.execute",
		ParamsSummary: `{"approvalId":"` + approvalID + `"}`,
		ResultCode:    "ok",
		Duration:      15 * time.Millisecond,
	}); err != nil {
		t.Fatalf("InsertAudit 失败: %v", err)
	}
	if err := st.InsertAudit(ctx, dispatch.AuditEntry{
		At:            time.Date(2026, 12, 17, 3, 30, 5, 0, time.UTC),
		ActorUserID:   "alice",
		TokenID:       "tok_1",
		MachineID:     "m1",
		Module:        "be",
		Tool:          "be.file.upload",
		ParamsSummary: `{"machineId":"m1","path":"/opt/app","fileName":"app.jar","content":"\u003c省略\u003e"}`,
		ApprovalID:    approvalID,
		ResultCode:    "ok",
		Duration:      12 * time.Millisecond,
	}); err != nil {
		t.Fatalf("InsertAudit 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/events?limit=10", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("事件接口应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []eventRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("解析事件响应失败: %v (%s)", err, w.Body.String())
	}
	if len(rows) != 2 {
		t.Fatalf("应当 2 条事件，实际 %d", len(rows))
	}
	var execRow, beRow eventRow
	for _, r := range rows {
		if r.Tool == "operation.execute" {
			execRow = r
		}
		if r.Tool == "be.file.upload" {
			beRow = r
		}
	}
	if beRow.SummaryText == "" || !strings.Contains(beRow.SummaryText, "单文件上线") {
		t.Errorf("be.file.upload 摘要不对: %+v", beRow)
	}
	if !strings.Contains(execRow.SummaryText, "执行审批操作") || !strings.Contains(execRow.SummaryText, "单文件上线") ||
		execRow.Target != "/opt/app/app.jar" {
		t.Errorf("operation.execute 未关联原审批单: %+v", execRow)
	}
	var p copyPayload
	if err := json.Unmarshal([]byte(execRow.CopyText), &p); err != nil {
		t.Fatalf("copyText 不是合法 JSON: %v (%s)", err, execRow.CopyText)
	}
	if p.RelatedTool != "be.file.upload" || p.Target != "/opt/app/app.jar" ||
		p.Result != "成功" || p.ResultCode != "ok" || p.DurationMs == nil || *p.DurationMs != 15 ||
		p.ApprovalID != approvalID || p.Machine.ID != "m1" {
		t.Errorf("operation.execute copyPayload 不对: %+v", p)
	}
	if execRow.ApprovalID != approvalID {
		t.Errorf("事件行未补出 approvalId: %+v", execRow)
	}
	if p.TimeUtc != "2026-12-17T03:30:05Z" {
		t.Errorf("timeUtc 不对: %q", p.TimeUtc)
	}
	if strings.Contains(execRow.CopyText, "QUJDREVGRw") {
		t.Errorf("事件复制文本泄漏 base64: %s", execRow.CopyText)
	}
}
