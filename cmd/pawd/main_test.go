package main

import (
	"strings"
	"testing"
)

// 能力清单从 handler 表反推：script / file 在 CP 侧是 PlaneLocal，但任务
// 仍要节点执行，不上报的话 CP 的能力闸门会把它们全拒掉。
func TestAgentCapabilitiesDerivedFromHandlers(t *testing.T) {
	caps := agentCapabilities(handlers(nil, ""))

	for _, want := range []string{"fs", "exec", "script", "file", "fe", "process", "diskusage", "procscan"} {
		found := false
		for _, c := range caps {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("能力清单里应当有 %s，实际 %v", want, caps)
		}
	}
}

// 关掉一个模块的 feature，它既不该有 handler，也不该上报能力。
func TestFeatureOffDropsHandlerAndCapability(t *testing.T) {
	h := handlers(map[string]bool{"file": false}, "")
	for kind := range h {
		if strings.HasPrefix(kind, "file.") {
			t.Errorf("file 关了不该还有 handler %s", kind)
		}
	}
	caps := agentCapabilities(h)
	for _, c := range caps {
		if c == "file" {
			t.Errorf("file 关了不该还上报能力，实际 %v", caps)
		}
	}
}

// 前端包上线能力也按 features 开关过滤。
func TestFeatureOffDropsFeHandlerAndCapability(t *testing.T) {
	h := handlers(map[string]bool{"fe": false}, "")
	for kind := range h {
		if strings.HasPrefix(kind, "fe.") {
			t.Errorf("fe 关了不该还有 handler %s", kind)
		}
	}
	caps := agentCapabilities(h)
	for _, c := range caps {
		if c == "fe" {
			t.Errorf("fe 关了不该还上报能力，实际 %v", caps)
		}
	}
}

func TestFeatureOffDropsProcessHandlerAndCapability(t *testing.T) {
	h := handlers(map[string]bool{"process": false}, "")
	for kind := range h {
		if strings.HasPrefix(kind, "process.") {
			t.Errorf("process 关了不该还有 handler %s", kind)
		}
	}
	caps := agentCapabilities(h)
	for _, c := range caps {
		if c == "process" {
			t.Errorf("process 关了不该还上报能力，实际 %v", caps)
		}
	}
}

func TestFeatureOffDropsDiskUsageHandlerAndCapability(t *testing.T) {
	h := handlers(map[string]bool{"diskusage": false}, "")
	for kind := range h {
		if strings.HasPrefix(kind, "diskusage.") {
			t.Errorf("diskusage 关了不该还有 handler %s", kind)
		}
	}
	caps := agentCapabilities(h)
	for _, c := range caps {
		if c == "diskusage" {
			t.Errorf("diskusage 关了不该还上报能力，实际 %v", caps)
		}
	}
}

func TestFeatureOffDropsProcScanHandlerAndCapability(t *testing.T) {
	h := handlers(map[string]bool{"procscan": false}, "")
	for kind := range h {
		if strings.HasPrefix(kind, "procscan.") {
			t.Errorf("procscan 关了不该还有 handler %s", kind)
		}
	}
	caps := agentCapabilities(h)
	for _, c := range caps {
		if c == "procscan" {
			t.Errorf("procscan 关了不该还上报能力，实际 %v", caps)
		}
	}
}
