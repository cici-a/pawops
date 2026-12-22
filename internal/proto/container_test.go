package proto

import "testing"

func TestNormalizeMachineTags(t *testing.T) {
	out, err := NormalizeMachineTags([]MachineTag{
		{Tag: TagContainerK8s, Detail: `{"ok":true}`},
		{Tag: TagContainerDocker, Detail: `{"version":"24.0"}`},
		{Tag: TagContainerDocker, Detail: `{"version":"dup"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Tag != TagContainerDocker || out[1].Tag != TagContainerK8s {
		t.Errorf("规范化结果不对: %+v", out)
	}
	if out, err := NormalizeMachineTags(nil); err != nil || len(out) != 0 {
		t.Errorf("空标签应当合法: %+v %v", out, err)
	}
	for _, bad := range [][]MachineTag{
		{{Tag: "arbitrary"}},
		{{Tag: TagContainerDocker, Detail: "not-json"}},
		{{Tag: TagContainerDocker, Detail: string(make([]byte, 3000))}},
	} {
		if _, err := NormalizeMachineTags(bad); err == nil {
			t.Errorf("%+v 应当被拒绝", bad)
		}
	}
}
