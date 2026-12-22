// Package processop 是"进程管理"的节点侧引擎：配置清单与启停脚本执行。
//
// 配置清单保存在 agent.json 的 processConfigs（CP 不落库）；脚本只能是目标
// 目录下的相对路径普通文件，目录必须落在 writeRoots 白名单内。启动/停止
// 成功后自动按（目录 + 启动脚本 + 停止脚本）去重写入配置清单。
package processop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/agent/poll"
	"paw/internal/agent/procscript"
	"paw/internal/module"
	"paw/internal/proto"
)

const (
	maxNoteRunes = 500
	maxMarkRunes = 64
)

type Ops struct {
	w         module.Whitelist
	statePath string
	runner    func(ctx context.Context, dir, script string) (string, bool, error)
}

// New 构造进程管理 Ops。
func New(w module.Whitelist, statePath string) *Ops {
	return &Ops{w: w, statePath: statePath, runner: procscript.RunBash}
}

var stateMu sync.Mutex

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成配置 id 失败: %w", err)
	}
	return "pcfg_" + hex.EncodeToString(b), nil
}

func (o *Ops) resolveDir(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("目录不能为空")
	}
	g := guard.New(o.w)
	real, err := g.Resolve(path, guard.Write)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("读目标路径失败: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("目标路径不是目录")
	}
	return real, nil
}

func normalizeNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if len([]rune(note)) > maxNoteRunes {
		return "", fmt.Errorf("备注不能超过 %d 字", maxNoteRunes)
	}
	return note, nil
}

func normalizeMark(mark string, required bool) (string, error) {
	mark = strings.TrimSpace(mark)
	if mark == "" {
		if required {
			return "", errors.New("标识不能为空")
		}
		return "", nil
	}
	if len([]rune(mark)) > maxMarkRunes {
		return "", fmt.Errorf("标识不能超过 %d 字", maxMarkRunes)
	}
	return mark, nil
}

func markOwner(st *poll.State, mark, excludeID string) int {
	if mark == "" {
		return -1
	}
	for i := range st.ProcessConfigs {
		c := &st.ProcessConfigs[i]
		if c.ID == excludeID || c.Mark == "" {
			continue
		}
		if strings.EqualFold(c.Mark, mark) {
			return i
		}
	}
	return -1
}

func (o *Ops) validateConfigInput(path, startScript, stopScript, note, mark string) (realDir, start, stop, cleanNote, cleanMark string, err error) {
	realDir, err = o.resolveDir(path)
	if err != nil {
		return "", "", "", "", "", err
	}
	if start, err = procscript.CleanScriptName(startScript); err != nil {
		return "", "", "", "", "", fmt.Errorf("启动脚本：%w", err)
	}
	if stop, err = procscript.CleanScriptName(stopScript); err != nil {
		return "", "", "", "", "", fmt.Errorf("停止脚本：%w", err)
	}
	if cleanNote, err = normalizeNote(note); err != nil {
		return "", "", "", "", "", err
	}
	if cleanMark, err = normalizeMark(mark, true); err != nil {
		return "", "", "", "", "", err
	}
	return realDir, start, stop, cleanNote, cleanMark, nil
}

func (o *Ops) ConfigList(_ context.Context, _ proto.ProcessConfigListIn) (proto.ProcessConfigListOut, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.ProcessConfigListOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	items := st.ProcessConfigs
	if items == nil {
		items = []proto.ProcessConfig{}
	}
	return proto.ProcessConfigListOut{Items: items}, nil
}

func (o *Ops) ConfigPut(_ context.Context, in proto.ProcessConfigPutIn) (proto.ProcessConfigPutOut, error) {
	realDir, start, stop, note, mark, err := o.validateConfigInput(in.Path, in.StartScript, in.StopScript, in.Note, in.Mark)
	if err != nil {
		return proto.ProcessConfigPutOut{}, err
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.ProcessConfigPutOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	item, err := upsertConfig(&st, strings.TrimSpace(in.ID), realDir, start, stop, note, mark, false, false, true)
	if err != nil {
		return proto.ProcessConfigPutOut{}, err
	}
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.ProcessConfigPutOut{}, fmt.Errorf("保存配置失败: %w", err)
	}
	return proto.ProcessConfigPutOut{Item: item}, nil
}

func (o *Ops) ConfigDelete(_ context.Context, in proto.ProcessConfigDeleteIn) (proto.ProcessConfigDeleteOut, error) {
	if strings.TrimSpace(in.ID) == "" {
		return proto.ProcessConfigDeleteOut{}, errors.New("缺少配置 id")
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.ProcessConfigDeleteOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	idx := -1
	for i := range st.ProcessConfigs {
		if st.ProcessConfigs[i].ID == in.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return proto.ProcessConfigDeleteOut{}, errors.New("配置不存在")
	}
	st.ProcessConfigs = append(st.ProcessConfigs[:idx], st.ProcessConfigs[idx+1:]...)
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.ProcessConfigDeleteOut{}, fmt.Errorf("保存配置失败: %w", err)
	}
	return proto.ProcessConfigDeleteOut{OK: true}, nil
}

// upsertConfig 在已持锁的状态上新增或修改配置。
// preserveEmptyNote / preserveEmptyMark 为 true 时（脚本成功后自动入清单），
// 空备注或空标识不覆盖已有值；requireMark 为 true 时新增配置必须有标识。
func upsertConfig(st *poll.State, id, path, start, stop, note, mark string, preserveEmptyNote, preserveEmptyMark, requireMark bool) (proto.ProcessConfig, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if id == "" {
		idx := -1
		for i := range st.ProcessConfigs {
			c := &st.ProcessConfigs[i]
			if c.Path == path && c.StartScript == start && c.StopScript == stop {
				idx = i
				break
			}
		}
		if idx >= 0 {
			if mark != "" && markOwner(st, mark, st.ProcessConfigs[idx].ID) >= 0 {
				return proto.ProcessConfig{}, errors.New("标识已存在")
			}
			c := &st.ProcessConfigs[idx]
			if !preserveEmptyNote || note != "" {
				c.Note = note
			}
			if !preserveEmptyMark || mark != "" {
				c.Mark = mark
			}
			c.UpdatedAt = now
			return *c, nil
		}
		if requireMark && mark == "" {
			return proto.ProcessConfig{}, errors.New("标识不能为空")
		}
		if markOwner(st, mark, "") >= 0 {
			return proto.ProcessConfig{}, errors.New("标识已存在")
		}
		nid, err := newID()
		if err != nil {
			return proto.ProcessConfig{}, err
		}
		item := proto.ProcessConfig{
			ID: nid, Mark: mark, Path: path, StartScript: start, StopScript: stop,
			Note: note, CreatedAt: now, UpdatedAt: now,
		}
		st.ProcessConfigs = append(st.ProcessConfigs, item)
		return item, nil
	}
	idx := -1
	for i := range st.ProcessConfigs {
		if st.ProcessConfigs[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return proto.ProcessConfig{}, errors.New("配置不存在")
	}
	if requireMark && mark == "" {
		return proto.ProcessConfig{}, errors.New("标识不能为空")
	}
	if markOwner(st, mark, id) >= 0 {
		return proto.ProcessConfig{}, errors.New("标识已存在")
	}
	for j := range st.ProcessConfigs {
		if j != idx && st.ProcessConfigs[j].Path == path && st.ProcessConfigs[j].StartScript == start && st.ProcessConfigs[j].StopScript == stop {
			return proto.ProcessConfig{}, errors.New("相同目录与启停脚本的配置已存在")
		}
	}
	c := &st.ProcessConfigs[idx]
	c.Path = path
	c.StartScript = start
	c.StopScript = stop
	if !preserveEmptyNote || note != "" {
		c.Note = note
	}
	if !preserveEmptyMark || mark != "" {
		c.Mark = mark
	}
	c.UpdatedAt = now
	return *c, nil
}

func (o *Ops) run(ctx context.Context, action string, in proto.ProcessRunIn) (proto.ProcessRunOut, error) {
	realDir, err := o.resolveDir(in.Path)
	if err != nil {
		return proto.ProcessRunOut{}, err
	}
	start, err := procscript.CheckScript(realDir, in.StartScript)
	if err != nil {
		return proto.ProcessRunOut{}, fmt.Errorf("启动脚本：%w", err)
	}
	stop, err := procscript.CheckScript(realDir, in.StopScript)
	if err != nil {
		return proto.ProcessRunOut{}, fmt.Errorf("停止脚本：%w", err)
	}
	note, err := normalizeNote(in.Note)
	if err != nil {
		return proto.ProcessRunOut{}, err
	}
	mark, err := normalizeMark(in.Mark, false)
	if err != nil {
		return proto.ProcessRunOut{}, err
	}
	// 标识冲突要在执行脚本前拦下来，避免脚本已经跑完才报自动入清单失败。
	if mark != "" {
		stateMu.Lock()
		st, loadErr := poll.LoadState(o.statePath)
		if loadErr != nil {
			stateMu.Unlock()
			return proto.ProcessRunOut{}, fmt.Errorf("读 agent 配置失败: %w", loadErr)
		}
		for i := range st.ProcessConfigs {
			c := &st.ProcessConfigs[i]
			if c.Mark == "" || !strings.EqualFold(c.Mark, mark) {
				continue
			}
			if c.Path != realDir || c.StartScript != start || c.StopScript != stop {
				stateMu.Unlock()
				return proto.ProcessRunOut{}, errors.New("标识已存在：该标识已被其他配置使用")
			}
		}
		stateMu.Unlock()
	}
	script := start
	if action == "stop" {
		script = stop
	}
	out, truncated, runErr := o.runner(ctx, realDir, script)
	if action == "stop" && runErr != nil && procscript.StopScriptBenign(out, runErr) {
		runErr = nil
	}
	if runErr != nil {
		label := "启动"
		if action == "stop" {
			label = "停止"
		}
		msg := fmt.Errorf("%s进程脚本失败: %v（输出：%s）", label, runErr, strings.TrimSpace(out))
		if truncated {
			msg = fmt.Errorf("%s（输出已截断）", msg)
		}
		return proto.ProcessRunOut{Action: action, Output: out, Truncated: truncated}, msg
	}
	stateMu.Lock()
	st, err := poll.LoadState(o.statePath)
	if err == nil {
		var cfg proto.ProcessConfig
		cfg, err = upsertConfig(&st, "", realDir, start, stop, note, mark, true, true, false)
		if err == nil {
			err = poll.SaveState(o.statePath, st)
		}
		if err == nil {
			stateMu.Unlock()
			return proto.ProcessRunOut{Action: action, Output: out, Truncated: truncated, Config: cfg}, nil
		}
	}
	stateMu.Unlock()
	return proto.ProcessRunOut{Action: action, Output: out, Truncated: truncated},
		fmt.Errorf("脚本执行成功，但自动加入配置清单失败: %w", err)
}

func (o *Ops) Start(ctx context.Context, in proto.ProcessRunIn) (proto.ProcessRunOut, error) {
	return o.run(ctx, "start", in)
}

func (o *Ops) Stop(ctx context.Context, in proto.ProcessRunIn) (proto.ProcessRunOut, error) {
	return o.run(ctx, "stop", in)
}
