package store

import (
	"context"
	"testing"
)

func TestDataSourceCRUD(t *testing.T) {
	st, err := Open(t.TempDir() + "/paw.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ds := DataSource{
		ID: "ds_1", Name: "订单库", Dialect: "mysql", Host: "127.0.0.1", Port: 3306,
		Database: "orders", Username: "readonly", PasswordCipher: "v1:abc",
		TLSMode: "disable", Params: "{}", Enabled: true,
		CreatedAt: "2026-12-17T00:00:00Z", UpdatedAt: "2026-12-17T00:00:00Z",
	}
	if err := st.CreateDataSource(ctx, ds); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetDataSource(ctx, "ds_1")
	if err != nil || !ok || got.Name != "订单库" || !got.Enabled || got.PasswordCipher != "v1:abc" {
		t.Fatalf("读取不对: %+v ok=%v err=%v", got, ok, err)
	}
	if err := st.CreateDataSource(ctx, ds); err == nil {
		t.Error("重复 id/name 应失败")
	}
	ds.Name = "订单库2"
	ds.Enabled = false
	ds.UpdatedAt = "2026-12-17T01:00:00Z"
	updated, err := st.UpdateDataSource(ctx, ds)
	if err != nil || !updated {
		t.Fatalf("更新失败: %v %v", updated, err)
	}
	list, err := st.ListDataSources(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "订单库2" || list[0].Enabled {
		t.Fatalf("列表不对: %+v err=%v", list, err)
	}
	deleted, err := st.DeleteDataSource(ctx, "ds_1")
	if err != nil || !deleted {
		t.Fatalf("删除失败: %v %v", deleted, err)
	}
	if _, ok, _ := st.GetDataSource(ctx, "ds_1"); ok {
		t.Error("删除后仍能读到")
	}
}
