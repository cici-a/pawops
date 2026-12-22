package module

// Whitelist 是目标机白名单的快照，由 dispatch 从 store 取好后填入。
//
// agent 侧还有一份同样的白名单做二次校验：两边都要拒，只拒一边等于没拒。
//
// JSON tag 与 proto 的白名单信封、machines.whitelist 列的键名一致——三处
// 用同一组名字，改一处就要改三处。
type Whitelist struct {
	Read      []string `json:"read"`      // paths.read，决定能查什么、能下载什么
	Write     []string `json:"write"`     // writeRoots，决定能上传到哪
	Exec      []string `json:"exec"`      // execDirs / execFiles，决定能运行什么
	Deny      []string `json:"deny"`      // denyPaths，优先级最高
	ScriptDir string   `json:"scriptDir"` // managedScriptDir
}

// Progress 是长任务上报的进度。Done 必须单调递增。
type Progress struct {
	Done    int
	Total   int
	Message string
}

// Call 是 dispatch 交给模块的上下文。模块只能读，不能改。
type Call struct {
	ActorUserID string
	TokenID     string
	MachineID   string
	Whitelist   Whitelist
	// Capabilities 是目标机上报的能力清单。PlaneAgent 工具由 Gate.Check 判；
	// PlaneLocal 但需要节点配合的模块（script / file）在 Precheck 里自己判。
	Capabilities []string
	// QueryPerms 是目标机勾选的查询命令（已解析成生效集合，默认全勾）。
	// 只有 exec 的查询命令预检会看它。
	QueryPerms []string
	ApprovalID string

	emit func(Progress)
}

// NewCall 由 dispatch 构造 Call。emit 可以为 nil，表示这次调用没有进度通道。
func NewCall(actorUserID, tokenID, machineID string, wl Whitelist, emit func(Progress)) *Call {
	return &Call{
		ActorUserID: actorUserID,
		TokenID:     tokenID,
		MachineID:   machineID,
		Whitelist:   wl,
		emit:        emit,
	}
}

// Emit 上报进度。没有接进度通道时是空操作，模块不需要判空。
func (c *Call) Emit(p Progress) {
	if c == nil || c.emit == nil {
		return
	}
	c.emit(p)
}
