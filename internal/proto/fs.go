package proto

// fs 模块的入参与出参。
//
// 这些类型同时是两样东西：MCP 工具的 inputSchema 来源，以及 CP 下发给节点的
// 任务载荷。写成一份而不是两份——两份的字段名迟早分叉，而 JSON 分叉不会编译
// 报错，只会在运行时静默丢字段。
//
// machineId 在节点侧用不到（节点就是那台机），但放在同一个结构体里，CP 才能
// 从入参里取出它做闸门判定。

// StatIn 是 fs.stat 的入参。
type StatIn struct {
	MachineID string `json:"machineId"`
	Path      string `json:"path"`
}

// StatOut 是 fs.stat 的出参。
type StatOut struct {
	Type  string `json:"type"` // file / dir / other
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	Mtime string `json:"mtime"`
	// LineCount 只在普通文件且不超过 8 MiB 时给出：数一个 1 GB 日志的行数
	// 要读 1 GB，而 stat 是用来"快速看一眼"的。为 nil 表示没数，不是 0 行。
	LineCount *int64 `json:"lineCount,omitempty"`
}

// ListIn 是 fs.list 的入参。
type ListIn struct {
	MachineID  string `json:"machineId"`
	Path       string `json:"path"`
	MaxEntries int    `json:"maxEntries,omitempty"`
	Cursor     string `json:"cursor,omitempty"`
}

// Entry 是目录里的一项。
type Entry struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // file / dir / symlink / other
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	Mtime string `json:"mtime"`
	// Target 只在 Type 为 symlink 时给出。
	Target string `json:"target,omitempty"`
}

// ReadIn 是 fs.read 的入参。
type ReadIn struct {
	MachineID   string `json:"machineId"`
	Path        string `json:"path"`
	OffsetBytes int64  `json:"offsetBytes,omitempty"`
	MaxBytes    int    `json:"maxBytes,omitempty"`
}

// RangeIn 是 fs.range 的入参。
//
// 与 fs.read 的区别不是历史包袱：read 按 UTF-8 边界收尾，给人看；range 按字节
// 原样返回，给"拼回一个文件"用。两者对同一段字节的切法不同，合并会毁掉其中一个。
type RangeIn struct {
	MachineID string `json:"machineId"`
	Path      string `json:"path"`
	StartByte int64  `json:"startByte"`
	MaxBytes  int    `json:"maxBytes,omitempty"`
}

// Chunk 是一段字节。
//
// Text 与 Base64 二选一：内容是合法 UTF-8 时填 Text，否则填 Base64。不做
// 替换字符处理——把二进制当文本返回，等于让调用方拿到一份被悄悄改坏的数据。
type Chunk struct {
	Offset int64  `json:"offset"`
	Bytes  int    `json:"bytes"`
	Text   string `json:"text,omitempty"`
	Base64 string `json:"base64,omitempty"`
}

// TailIn 是 fs.tail 的入参。
type TailIn struct {
	MachineID string `json:"machineId"`
	Path      string `json:"path"`
	Lines     int    `json:"lines,omitempty"`
}

// TailOut 是 fs.tail 的出参。
//
// 不分页：tail 的语义就是"只要尾部"。ByteOffset 是返回文本在文件里的起始偏移，
// 想往前继续读就用 fs.range。
type TailOut struct {
	Text       string `json:"text"`
	ByteOffset int64  `json:"byteOffset"`
	Lines      int    `json:"lines"`
}

// GrepIn 是 fs.grep 的入参。pattern 用 Go RE2，不支持回溯引用与环视。
type GrepIn struct {
	MachineID    string `json:"machineId"`
	Path         string `json:"path"`
	Pattern      string `json:"pattern"`
	MaxMatches   int    `json:"maxMatches,omitempty"`
	OffsetBytes  int64  `json:"offsetBytes,omitempty"`
	ContextLines int    `json:"contextLines,omitempty"`
}

// Match 是一条命中或一行上下文。
type Match struct {
	// Offset 是这一行在文件里的字节偏移。续扫用它，比行号可靠——续扫时
	// 行号只能从本次起点重新计数。
	Offset int64  `json:"offset"`
	Line   int64  `json:"line"`
	Text   string `json:"text"`
	// Hit 为 false 表示这是上下文行，不是命中行。
	Hit bool `json:"hit"`
}
