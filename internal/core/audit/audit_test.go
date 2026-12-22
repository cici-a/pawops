package audit

import (
	"context"
	"errors"
	"testing"
	"time"

	"paw/internal/core/dispatch"
	"paw/internal/module"
)

type fakeStore struct {
	entries []dispatch.AuditEntry
	err     error
}

func (f *fakeStore) InsertAudit(ctx context.Context, e dispatch.AuditEntry) error {
	f.entries = append(f.entries, e)
	return f.err
}

func valid() dispatch.AuditEntry {
	return dispatch.AuditEntry{
		At:          time.Now(),
		ActorUserID: "u1",
		TokenID:     "t1",
		Module:      "fs",
		Tool:        "fs.read",
		ResultCode:  "ok",
	}
}

func TestNewRejectsNilStore(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil store 应当报错")
	}
}

func TestRecordDelegates(t *testing.T) {
	fs := &fakeStore{}
	r, err := New(fs)
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}

	in := valid()
	in.DenyLayer = module.DenyScope
	in.Duration = 5 * time.Millisecond

	if err := r.Record(context.Background(), in); err != nil {
		t.Fatalf("Record 失败: %v", err)
	}
	if len(fs.entries) != 1 {
		t.Fatalf("应当落 1 条，实际 %d", len(fs.entries))
	}
	if fs.entries[0].DenyLayer != module.DenyScope {
		t.Errorf("DenyLayer 没透传: %v", fs.entries[0].DenyLayer)
	}
}

// 缺关键字段就拒绝写入，而不是补默认值——一条没有 module/tool 的审计，
// 事后查不出是哪个工具干的，等于没记。
func TestRecordRejectsIncompleteEntries(t *testing.T) {
	cases := map[string]func(*dispatch.AuditEntry){
		"缺 module":     func(e *dispatch.AuditEntry) { e.Module = "" },
		"缺 tool":       func(e *dispatch.AuditEntry) { e.Tool = "" },
		"缺 actor":      func(e *dispatch.AuditEntry) { e.ActorUserID = "" },
		"缺 token_id":   func(e *dispatch.AuditEntry) { e.TokenID = "" },
		"缺 resultCode": func(e *dispatch.AuditEntry) { e.ResultCode = "" },
	}

	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			fs := &fakeStore{}
			r, _ := New(fs)

			in := valid()
			breakIt(&in)

			if err := r.Record(context.Background(), in); err == nil {
				t.Fatal("不完整的记录应当被拒")
			}
			if len(fs.entries) != 0 {
				t.Error("被拒的记录不该落库")
			}
		})
	}
}

func TestRecordPropagatesStoreError(t *testing.T) {
	boom := errors.New("磁盘满")
	r, _ := New(&fakeStore{err: boom})

	err := r.Record(context.Background(), valid())
	if err == nil {
		t.Fatal("存储错误应当传出来——dispatch 靠它判定这次调用作废")
	}
	if !errors.Is(err, boom) {
		t.Errorf("应当包住原始错误: %v", err)
	}
}
