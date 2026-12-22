package web

import "embed"

// consoleAssets 把控制台的 HTML / CSS / JS 打进二进制。
//
// 为什么用 embed 而不是读磁盘：CP 以单文件分发，运行目录里没有 assets；
// 而且页面不允许引外部资源，内嵌是唯一能保证离线可用的做法。
//
//go:embed assets
var consoleAssets embed.FS
