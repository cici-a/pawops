package transport

import (
	"context"
	"testing"

	"paw/internal/proto"
)

func TestHeartbeatReportsAndClearsMachineTags(t *testing.T) {
	r := newRig(t)
	secret := r.enrollAgent(t, "host-a", "linux/amd64", []string{"container"})

	tags := []proto.MachineTag{{Tag: proto.TagContainerDocker, Detail: `{"version":"24.0"}`}}
	code, body := r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"container"}, Tags: &tags,
	})
	if code != 200 {
		t.Fatalf("心跳失败: %d %s", code, body)
	}
	if has, err := r.store.MachineHasTag(context.Background(), "host-a", proto.TagContainerDocker); err != nil || !has {
		t.Fatalf("标签没有落库: has=%v err=%v", has, err)
	}

	// 老版本不带 tags 字段时不能清空已有标签。
	code, body = r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"container"},
	})
	if code != 200 {
		t.Fatalf("心跳失败: %d %s", code, body)
	}
	if has, _ := r.store.MachineHasTag(context.Background(), "host-a", proto.TagContainerDocker); !has {
		t.Error("nil tags 不应清空旧标签")
	}

	// 新版本显式上报空数组表示探测失败/权限不足，应清空。
	empty := []proto.MachineTag{}
	code, body = r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"container"}, Tags: &empty,
	})
	if code != 200 {
		t.Fatalf("心跳失败: %d %s", code, body)
	}
	if has, _ := r.store.MachineHasTag(context.Background(), "host-a", proto.TagContainerDocker); has {
		t.Error("空 tags 应当清空旧标签")
	}

	bad := []proto.MachineTag{{Tag: "evil.tag"}}
	code, _ = r.post(t, proto.PathHeartbeat, secret, proto.HeartbeatRequest{
		AgentVersion: "test", Capabilities: []string{"container"}, Tags: &bad,
	})
	if code != 400 {
		t.Errorf("未知标签应当 400，实际 %d", code)
	}
}
