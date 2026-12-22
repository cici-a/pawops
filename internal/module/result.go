package module

// MaxTextBytes 是单次返回文本的上限。超了必须二选一：分页（NextCursor）
// 或转 ResourceLink。静默裁剪是缺陷，不是优化。
const MaxTextBytes = 64 << 10

// Result 是工具的返回值，由 dispatch 组装。
//
// 模块的 Handler 返回自己的 typed output，dispatch 把它填进 Structured，
// 并生成一份人可读的 Text。
//
// JSON tag 是**上线格式**：MCP 的 structuredContent 原样序列化这个结构。
// 不写 tag 会得到 Text/Structured/Truncated 这种大写字段名，和协议里其他
// 所有字段（machineId、nextCursor）不一致，客户端按小驼峰取值会全部取空。
type Result struct {
	// Text 给人看的摘要，一句话。
	Text string `json:"text"`
	// Structured 与 OutputSchema 一致，机器可读。
	Structured any `json:"structured,omitempty"`
	// Truncated 为 true 表示内容被截断。截断必须显式标记，所以不加 omitempty。
	Truncated bool `json:"truncated"`
	// NextCursor 是列表类工具的分页游标，空表示到底。
	NextCursor string `json:"nextCursor,omitempty"`
	// Resource 非空时表示大内容只回引用，不回正文。
	Resource *ResourceLink `json:"resource,omitempty"`
}

// ResourceLink 指向一段不随 MCP 传输的字节。
//
// 文件内容一律走它：MCP 不适合承载文件体，客户端拿 URI 走独立 HTTP 通道取。
type ResourceLink struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// Page 是会截断或分页的模块的输出类型。
//
// 模块自己知道截断了没有，dispatch 不该猜。Handler 返回 Page[T] 时，dispatch
// 通过 Paged 接口取出 Truncated 与 NextCursor 填进 Result；返回普通 struct 则
// 视为不分页、未截断。这样"截断必须显式标记"才是机制，不是靠模块自觉。
//
// NextCursor 的语义由模块自己定义，对调用方是 opaque：列表类工具放上一页最后
// 一个元素的键，字节分页类工具放下一个偏移的十进制字符串。
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"nextCursor,omitempty"`
	// Truncated 不加 omitempty：截断必须显式出现，连 false 也要写出来。
	Truncated bool `json:"truncated"`
}

// PageInfo 让 Page[T] 满足 Paged。泛型方法不能自己带类型参数，所以这里用值接收者。
func (p Page[T]) PageInfo() (nextCursor string, truncated bool) {
	return p.NextCursor, p.Truncated
}

// Paged 是 dispatch 从任意模块输出里取截断信息用的接口，不关心元素类型。
type Paged interface {
	PageInfo() (nextCursor string, truncated bool)
}
