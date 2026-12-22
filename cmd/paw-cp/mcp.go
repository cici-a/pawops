package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"paw/internal/core/auth"
	"paw/internal/core/dispatch"
	"paw/internal/module"
)

// buildMCPServer 构造 MCP 服务端并注册工具。单独拆出来是为了能在测试里
// 用内存传输连一个真客户端，验证"关掉的模块确实不在工具清单里"。
func buildMCPServer(d *dispatch.Dispatcher, on func(name string) bool) (*mcp.Server, error) {
	// 所有工具共用同一个输出信封 module.Result。
	//
	// 不按各工具的 Out 类型生成 schema，是因为 Truncated / NextCursor 必须对
	// 每次调用都可见——它们由 dispatch 填在 Result 上，而各工具自己的 Out 里
	// 未必有这两个字段。宁可输出形状统一，也不能让"截断"偶尔消失。
	outSchema, err := jsonschema.ForType(reflect.TypeOf(module.Result{}), nil)
	if err != nil {
		return nil, fmt.Errorf("生成输出 schema 失败: %w", err)
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "paw-cp",
		Title:   "Paw 运维控制面",
		Version: Version,
	}, nil)

	count := 0
	for _, m := range module.All() {
		if on != nil && !on(m.Name) {
			continue
		}
		for i := range m.Tools {
			if err := addTool(srv, d, &m.Tools[i], outSchema); err != nil {
				return nil, err
			}
			count++
		}
	}
	if count == 0 {
		return nil, errors.New("没有注册任何工具，MCP 起来了也没用")
	}

	return srv, nil
}

// mountMCP 把 module.All() 里的每个工具挂到 MCP 服务端，返回 handler。
//
// 工具是动态注册的：新模块只要在 modules/all 里加一行 blank import，这里不用
// 改。所以不能用 AddTool[In, Out]——那要求 In/Out 是编译期具体类型，每加一个
// 工具就要改一处，正好破坏"模块独立增减"。
//
// on 决定某个模块是否启用：被关掉的模块，它的工具根本不会出现在工具清单里，
// 也调不到。用谓词而不是 map，是为了让调用方直接传 cfg.FeatureOn，判定规则
// 只有一处。
func mountMCP(d *dispatch.Dispatcher, on func(name string) bool) (http.Handler, error) {
	srv, err := buildMCPServer(d, on)
	if err != nil {
		return nil, err
	}

	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{
			// Stateless：协议的这一版已删会话与断线续传，SDK 也只在这个模式下
			// 接受。无会话意味着审批句柄、上传会话都必须是 CP 签发并落库的显式 id。
			Stateless: true,
			// 直接回 application/json 而不是 SSE：无会话的服务端没有流可推，
			// SSE 只会让 curl 和简单客户端更难用。
			JSONResponse: true,
			// 关掉 SDK 的 localhost Host 校验：它防的是"本机服务被 DNS rebinding
			// 打"，而 CP 监听 loopback 只是为了让 nginx 反代——请求带 Host:
			// 192.0.2.10 是正常流量，会被这条校验 403 掉。
			//
			// 真正的边界不是 Host 头：每个 /mcp 请求都要 Bearer token，且 token
			// 校验不缓存。放开 Host 不会多出一个匿名入口。
			DisableLocalhostProtection: true,
		},
	), nil
}

func addTool(srv *mcp.Server, d *dispatch.Dispatcher, t *module.Tool, outSchema *jsonschema.Schema) error {
	inSchema, err := jsonschema.ForType(t.InputType(), nil)
	if err != nil {
		return fmt.Errorf("工具 %s 的入参生成 schema 失败: %w", t.Name, err)
	}

	name := t.Name
	handler := func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		p, ok := auth.PrincipalFromContext(ctx)
		if !ok {
			// 走到这里说明 /mcp 没套 Bearer 中间件。拒绝而不是放行：一个匿名
			// 的调用者不该拿到任何工具，哪怕只是列清单。
			return nil, errors.New("请求没有经过 Bearer 认证，拒绝执行")
		}

		// req.Params.Arguments 是客户端发来的原始 JSON，原样交给 dispatch。
		// 不先解成 map[string]any 再序列化回去：那一趟会丢掉数字精度与整数/
		// 浮点的区别，而参数里恰好有 offsetBytes、maxBytes 这类整数字段。
		res, err := d.Call(ctx, p, name, req.Params.Arguments)
		if err != nil {
			if deny, ok := module.As(err); ok {
				// 只回 Public：Detail 里可能有具体路径与白名单全文，低权限
				// token 不该看到别机的配置。
				return nil, fmt.Errorf("被拒绝（%s）：%s", deny.Layer, deny.Public)
			}
			return nil, err
		}

		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: res.Text}},
			StructuredContent: res,
		}, nil
	}

	ann := &mcp.ToolAnnotations{
		ReadOnlyHint: t.ReadOnly,
		// 只读工具重复调用没有副作用；非只读的不敢这么声明。
		IdempotentHint: t.ReadOnly,
	}
	if t.Destructive {
		yes := true
		ann.DestructiveHint = &yes
	}

	srv.AddTool(&mcp.Tool{
		Name:         t.Name,
		Description:  t.Description,
		InputSchema:  inSchema,
		OutputSchema: outSchema,
		Annotations:  ann,
	}, handler)

	return nil
}
