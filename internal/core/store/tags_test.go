package store

import (
	"context"
	"testing"

	"paw/internal/proto"
)

func TestMachineTagsReplaceListAndClear(t *testing.T) {
	s := openTemp(t)
	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	ctx := context.Background()
	if err := s.EnrollMachine(ctx, MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceMachineTags(ctx, "host-a", []proto.MachineTag{
		{Tag: proto.TagContainerDocker, Detail: `{"version":"24.0"}`},
	}); err != nil {
		t.Fatal(err)
	}
	has, err := s.MachineHasTag(ctx, "host-a", proto.TagContainerDocker)
	if err != nil || !has {
		t.Fatalf("应当带 docker 标签: %v %v", has, err)
	}
	rows, err := s.ListMachinesByTag(ctx, proto.TagContainerDocker)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MachineID != "host-a" || rows[0].Detail != `{"version":"24.0"}` {
		t.Errorf("按标签列主机不对: %+v", rows)
	}
	if err := s.ReplaceMachineTags(ctx, "host-a", []proto.MachineTag{
		{Tag: proto.TagContainerDocker, Detail: `{"version":"25.0"}`},
		{Tag: proto.TagContainerK8s, Detail: `{"ok":true}`},
	}); err != nil {
		t.Fatal(err)
	}
	tags, err := s.ListMachineTags(ctx, "host-a")
	if err != nil || len(tags) != 2 {
		t.Fatalf("整体替换不对: %+v %v", tags, err)
	}
	if err := s.ReplaceMachineTags(ctx, "host-a", []proto.MachineTag{}); err != nil {
		t.Fatal(err)
	}
	if has, _ := s.MachineHasTag(ctx, "host-a", proto.TagContainerDocker); has {
		t.Error("空标签应当清掉旧标签")
	}
	if rows, _ := s.ListMachinesByTag(ctx, proto.TagContainerDocker); len(rows) != 0 {
		t.Errorf("清空后不应再列出主机: %+v", rows)
	}
}
