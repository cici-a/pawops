// Package safepath 集中判断“哪些路径不能作为白名单根”。
//
// CP 的白名单编辑与节点 guard 的根规范化共用这份判定，避免一边拒绝、
// 另一边又把符号链接解析到系统目录后放行。
package safepath

import (
	"path"
	"strings"
)

// exact 是不允许直接当作白名单根的系统常规目录。
//
// 子目录通常允许（如 /opt/paw-demo/data、/opt/app/logs），
// 但下面 sensitiveSubtrees 里的敏感子树会连同子目录一起拦掉。
var exact = map[string]bool{
	"/":               true,
	"/bin":            true,
	"/sbin":           true,
	"/usr":            true,
	"/usr/bin":        true,
	"/usr/sbin":       true,
	"/usr/lib":        true,
	"/usr/lib64":      true,
	"/usr/local":      true,
	"/usr/local/bin":  true,
	"/usr/local/sbin": true,
	"/lib":            true,
	"/lib32":          true,
	"/lib64":          true,
	"/libx32":         true,
	"/etc":            true,
	"/boot":           true,
	"/dev":            true,
	"/proc":           true,
	"/sys":            true,
	"/root":           true,
	"/home":           true,
	"/var":            true,
	"/var/log":        true,
	"/var/lib":        true,
	"/var/run":        true,
	"/var/tmp":        true,
	"/run":            true,
	"/tmp":            true,
	"/opt":            true,
	"/srv":            true,
	"/mnt":            true,
	"/media":          true,
	"/lost+found":     true,
}

// sensitiveSubtrees 是连同其下所有子路径一起禁止的敏感子树。
//
// 只拦“整目录”挡不住 /etc/ssh、/etc/shadow、/usr/bin/xxx、/var/lib/docker
// 这类敏感子路径；这些不能作为白名单根。
var sensitiveSubtrees = []string{
	"/etc",
	"/bin",
	"/sbin",
	"/usr/bin",
	"/usr/sbin",
	"/usr/lib",
	"/usr/lib32",
	"/usr/lib64",
	"/usr/libx32",
	"/usr/local/bin",
	"/usr/local/sbin",
	"/lib",
	"/lib32",
	"/lib64",
	"/libx32",
	"/boot",
	"/dev",
	"/proc",
	"/sys",
	"/var/lib",
	"/var/run",
	"/var/spool",
	"/run",
}

// secretSegments 是任意位置出现都不允许作为白名单根的目录名。
var secretSegments = map[string]bool{
	".ssh":    true,
	".gnupg":  true,
	".docker": true,
	".kube":   true,
}

// IsProtectedRoot 判断 p 是否是禁止作为白名单根的系统目录或敏感路径。
//
// 入参可以是绝对路径字符串（斜杠或反斜杠均可）；只做语法判断，不访问文件系统。
func IsProtectedRoot(p string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if s == "" {
		return true
	}
	clean := path.Clean(s)
	if clean == "." || clean == "/" || exact[clean] {
		return true
	}
	for _, pre := range sensitiveSubtrees {
		if clean == pre || strings.HasPrefix(clean, pre+"/") {
			return true
		}
	}
	for _, seg := range strings.Split(clean, "/") {
		if secretSegments[seg] {
			return true
		}
	}
	return false
}
