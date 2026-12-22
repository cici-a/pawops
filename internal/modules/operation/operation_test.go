package operation

import (
	"context"
	"errors"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/module/modtest"
)

func TestContract(t *testing.T) { modtest.RunContract(t, "operation") }

type fakeStore struct {
	recs map[string]Record
	err  error
}

func (f *fakeStore) Get(ctx context.Context, id string) (Record, bool, error) {
	if f.err != nil {
		return Record{}, false, f.err
	}
	r, ok := f.recs[id]
	return r, ok, nil
}

func (f *fakeStore) List(ctx context.Context, userID, state string, limit int) ([]Record, error) {
	var out []Record
	for _, r := range f.recs {
		if userID != "" && r.UserID != userID {
			continue
		}
		if state != "" && r.State != state {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeStore) Abandon(ctx context.Context, id string) error {
	r, ok := f.recs[id]
	if !ok {
		return errors.New("不存在")
	}
	r.State = "abandoned"
	f.recs[id] = r
	return nil
}

type fakeExec struct {
	called []string
	res    *module.Result
	err    error
}

func (f *fakeExec) ExecuteApproved(ctx context.Context, id string) (*module.Result, error) {
	f.called = append(f.called, id)
	return f.res, f.err
}

func withStore(t *testing.T, s Store, e Executor) {
	t.Helper()
	prevS, prevE := store, executor
	Configure(s, e)
	t.Cleanup(func() { Configure(prevS, prevE) })
}

func TestModuleShape(t *testing.T) {
	m, ok := module.Get("operation")
	if !ok {
		t.Fatal("operation 模块没注册")
	}
	if m.Plane != module.PlaneLocal {
		t.Errorf("operation 必须是 PlaneLocal")
	}

	names := map[string]bool{}
	for _, t2 := range m.Tools {
		names[t2.Name] = true
	}
	for _, want := range []string{
		"operation.get", "operation.list", "operation.wait",
		"operation.execute", "operation.abandon",
	} {
		if !names[want] {
			t.Errorf("缺少工具 %s", want)
		}
	}
	// approve 永远不作为 MCP 工具存在。
	for n := range names {
		if n == "operation.approve" {
			t.Fatal("operation.approve 不能是 MCP 工具：批准只在管理端")
		}
	}
}

func TestGetOnlyOwnApprovals(t *testing.T) {
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1", State: "pending"},
	}}, &fakeExec{})

	call := module.NewCall("u1", "tok", "", module.Whitelist{}, nil)
	if _, err := get(context.Background(), call, GetIn{ApprovalID: "apr_1"}); err != nil {
		t.Fatalf("本人应当能查: %v", err)
	}

	other := module.NewCall("u2", "tok", "", module.Whitelist{}, nil)
	if _, err := get(context.Background(), other, GetIn{ApprovalID: "apr_1"}); err == nil {
		t.Fatal("别人的单不该查得到")
	}
}

func TestExecuteCallsExecutor(t *testing.T) {
	ex := &fakeExec{res: &module.Result{Text: "ok"}}
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1", State: "approved"},
	}}, ex)

	call := module.NewCall("u1", "tok", "", module.Whitelist{}, nil)
	res, err := execute(context.Background(), call, GetIn{ApprovalID: "apr_1"})
	if err != nil {
		t.Fatalf("execute 失败: %v", err)
	}
	if res.Text != "ok" {
		t.Errorf("结果不对: %+v", res)
	}
	if len(ex.called) != 1 || ex.called[0] != "apr_1" {
		t.Errorf("执行器没被调用: %v", ex.called)
	}
}

func TestExecuteRejectsOtherUsersApproval(t *testing.T) {
	ex := &fakeExec{}
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1", State: "approved"},
	}}, ex)

	call := module.NewCall("u2", "tok", "", module.Whitelist{}, nil)
	if _, err := execute(context.Background(), call, GetIn{ApprovalID: "apr_1"}); err == nil {
		t.Fatal("不能执行别人的审批单")
	}
	if len(ex.called) != 0 {
		t.Error("被拒时不该调用执行器")
	}
}

func TestListOnlyOwn(t *testing.T) {
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1"},
		"apr_2": {ApprovalID: "apr_2", UserID: "u2"},
	}}, &fakeExec{})

	call := module.NewCall("u1", "tok", "", module.Whitelist{}, nil)
	page, err := list(context.Background(), call, ListIn{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ApprovalID != "apr_1" {
		t.Errorf("只能列自己的单: %+v", page.Items)
	}
}

func TestWaitReturnsImmediatelyOnTerminalState(t *testing.T) {
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1", State: "rejected"},
	}}, &fakeExec{})

	call := module.NewCall("u1", "tok", "", module.Whitelist{}, nil)
	start := time.Now()
	rec, err := wait(context.Background(), call, WaitIn{ApprovalID: "apr_1", Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != "rejected" {
		t.Errorf("应当返回 rejected，实际 %s", rec.State)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("终态应当立刻返回，不该等到超时")
	}
}

func TestWaitRejectsOversizeTimeout(t *testing.T) {
	withStore(t, &fakeStore{}, &fakeExec{})

	call := module.NewCall("u1", "tok", "", module.Whitelist{}, nil)
	if _, err := wait(context.Background(), call, WaitIn{ApprovalID: "apr_1", Timeout: 99}); err == nil {
		t.Fatal("超时上限应当被拒")
	}
}

func TestAbandonOnlyOwn(t *testing.T) {
	withStore(t, &fakeStore{recs: map[string]Record{
		"apr_1": {ApprovalID: "apr_1", UserID: "u1", State: "pending"},
	}}, &fakeExec{})

	call := module.NewCall("u2", "tok", "", module.Whitelist{}, nil)
	if _, err := abandon(context.Background(), call, GetIn{ApprovalID: "apr_1"}); err == nil {
		t.Fatal("不能放弃别人的单")
	}
}

func TestWithoutStoreFailsLoudly(t *testing.T) {
	prevS, prevE := store, executor
	Configure(nil, nil)
	t.Cleanup(func() { Configure(prevS, prevE) })

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	if _, err := get(context.Background(), call, GetIn{ApprovalID: "a"}); err == nil {
		t.Error("没注入 store 时应当报错")
	}
	if _, err := execute(context.Background(), call, GetIn{ApprovalID: "a"}); err == nil {
		t.Error("没注入执行器时应当报错")
	}
}
