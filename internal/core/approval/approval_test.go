package approval

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"paw/internal/core/store"
)

func newStore(t *testing.T) *Store {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	ap, err := New(st)
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	return ap
}

func req() Request {
	return Request{
		TokenID:   "tok_1",
		UserID:    "u1",
		MachineID: "host-a",
		Tool:      "transfer.upload.commit",
		Args:      []byte(`{"machineId":"host-a","uploadId":"upl_1"}`),
	}
}

func TestCreateStartsPending(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, err := ap.Create(ctx, req())
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}

	a, ok, err := ap.Get(ctx, id)
	if err != nil || !ok {
		t.Fatalf("Get 失败: ok=%v err=%v", ok, err)
	}
	if a.State != Pending {
		t.Errorf("新单应当是 pending，实际 %s", a.State)
	}
	if a.Tool != "transfer.upload.commit" {
		t.Errorf("工具名不对: %q", a.Tool)
	}
	if a.ArgsHash != HashArgs([]byte(a.Args)) {
		t.Error("参数指纹与参数不一致")
	}
	if a.ExpiresAt.Before(time.Now()) {
		t.Error("过期时间应当在未来")
	}
}

func TestApproveThenClaim(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())
	if err := ap.Approve(ctx, id, "boss"); err != nil {
		t.Fatalf("批准失败: %v", err)
	}

	a, _, _ := ap.Get(ctx, id)
	if a.State != Approved {
		t.Fatalf("批准后应当是 approved，实际 %s", a.State)
	}
	if a.DecidedBy != "boss" {
		t.Errorf("批准人没记上: %q", a.DecidedBy)
	}

	ok, err := ap.Claim(ctx, id)
	if err != nil {
		t.Fatalf("Claim 失败: %v", err)
	}
	if !ok {
		t.Fatal("第一次 Claim 应当成功")
	}

	// 第二次必须失败：一次性 nonce。
	ok, err = ap.Claim(ctx, id)
	if err != nil {
		t.Fatalf("第二次 Claim 不该报错: %v", err)
	}
	if ok {
		t.Fatal("同一张单 Claim 两次，第二次必须失败")
	}
}

func TestClaimRequiresApproved(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())

	ok, err := ap.Claim(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("pending 的单不能被 Claim")
	}
}

func TestApproveOnlyFromPending(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())
	if err := ap.Approve(ctx, id, "boss"); err != nil {
		t.Fatal(err)
	}
	if err := ap.Approve(ctx, id, "boss"); err == nil {
		t.Fatal("已经 approved 的单不能再批一次")
	}
	if err := ap.Reject(ctx, id, "boss"); err == nil {
		t.Fatal("已经 approved 的单不能被拒")
	}
}

func TestRejectThenCannotClaim(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())
	if err := ap.Reject(ctx, id, "boss"); err != nil {
		t.Fatal(err)
	}

	ok, err := ap.Claim(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("被拒的单不能被 Claim")
	}
}

// 过期未决的单在 Get 时转成 expired，不需要后台定时器。
func TestExpiredCannotBeApprovedOrClaimed(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	r := req()
	r.TTL = time.Nanosecond // 建出来立刻过期
	id, err := ap.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}

	a, ok, err := ap.Get(ctx, id)
	if err != nil || !ok {
		t.Fatalf("Get 失败: ok=%v err=%v", ok, err)
	}
	if a.State != Expired {
		t.Errorf("过期的单应当显示 expired，实际 %s", a.State)
	}

	if err := ap.Approve(ctx, id, "boss"); err == nil {
		t.Fatal("过期的单不能被批准")
	}
	if ok, _ := ap.Claim(ctx, id); ok {
		t.Fatal("过期的单不能被 Claim")
	}
}

func TestFinishMarksSucceededOrFailed(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())
	_ = ap.Approve(ctx, id, "boss")
	_, _ = ap.Claim(ctx, id)

	if err := ap.Finish(ctx, id, true, ""); err != nil {
		t.Fatal(err)
	}
	a, _, _ := ap.Get(ctx, id)
	if a.State != Succeeded {
		t.Errorf("应当 succeeded，实际 %s", a.State)
	}

	id2, _ := ap.Create(ctx, req())
	_ = ap.Approve(ctx, id2, "boss")
	_, _ = ap.Claim(ctx, id2)
	if err := ap.Finish(ctx, id2, false, "sha256 不一致"); err != nil {
		t.Fatal(err)
	}
	a2, _, _ := ap.Get(ctx, id2)
	if a2.State != Failed {
		t.Errorf("应当 failed，实际 %s", a2.State)
	}
	if a2.Result != "sha256 不一致" {
		t.Errorf("失败原因没记上: %q", a2.Result)
	}
}

func TestAbandonOnlyBeforeExecution(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	id, _ := ap.Create(ctx, req())
	if err := ap.Abandon(ctx, id); err != nil {
		t.Fatalf("pending 应当可以放弃: %v", err)
	}
	a, _, _ := ap.Get(ctx, id)
	if a.State != Abandoned {
		t.Errorf("应当 abandoned，实际 %s", a.State)
	}

	// 已经执行过的不能放弃。
	id2, _ := ap.Create(ctx, req())
	_ = ap.Approve(ctx, id2, "boss")
	_, _ = ap.Claim(ctx, id2)
	if err := ap.Abandon(ctx, id2); err == nil {
		t.Fatal("已执行的单不能被放弃")
	}
}

func TestListFiltersByUserAndState(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	r1 := req()
	id1, _ := ap.Create(ctx, r1)

	r2 := req()
	r2.UserID = "u2"
	id2, _ := ap.Create(ctx, r2)
	_ = ap.Approve(ctx, id2, "boss")

	all, err := ap.List(ctx, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Errorf("应当有 2 张单，实际 %d", len(all))
	}

	mine, _ := ap.List(ctx, "u1", "", 0)
	if len(mine) != 1 || mine[0].ID != id1 {
		t.Errorf("按用户过滤没生效: %+v", mine)
	}

	approved, _ := ap.List(ctx, "", Approved, 0)
	if len(approved) != 1 || approved[0].ID != id2 {
		t.Errorf("按状态过滤没生效: %+v", approved)
	}
}

func TestGetUnknownReturnsFalse(t *testing.T) {
	ap := newStore(t)

	_, ok, err := ap.Get(context.Background(), "apr_nope")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("不存在的单不该查到")
	}
}

func TestExpireBatch(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	r := req()
	r.TTL = time.Nanosecond
	_, _ = ap.Create(ctx, r)
	time.Sleep(2 * time.Millisecond)

	n, err := ap.Expire(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("应当过期 1 张，实际 %d", n)
	}
}

func TestListFilteredExpiresStale(t *testing.T) {
	ap := newStore(t)
	ctx := context.Background()

	r := req()
	r.TTL = time.Nanosecond
	id, err := ap.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)

	list, err := ap.List(ctx, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.ID == id {
			if a.State != Expired {
				t.Fatalf("列表查询应先清理过期单，实际 %s", a.State)
			}
			return
		}
	}
	t.Fatalf("列表里没有找到刚创建的审批单 %s", id)
}
