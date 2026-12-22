package web

import (
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// isCrossSiteRequest 拒绝跨站发起的写请求，并拒绝表单/纯文本 Content-Type。
//
// 管理端只依赖 Basic Auth，浏览器会把已缓存的 Basic 凭据自动带到同源请求上；
// 没有这层校验时，恶意页面可以用表单 POST 借管理员身份批准审批单、改白名单、
// 回退文件或签发 token。浏览器发起的写请求至少会带 Origin 或 Sec-Fetch-Site；
// 非浏览器客户端（curl）没有这两个头，仍可正常使用。
func isCrossSiteRequest(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" || !originHostMatches(u, r.Host) {
			return true
		}
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || (mt != "application/json" && mt != "application/octet-stream") {
			return true
		}
	}
	return false
}

// originHostMatches 比较 Origin 与 Host。反代可能把 Host 的端口去掉
// （nginx 的 $host 不含端口），此时只比较主机名；Host 带端口时要求完全一致。
func originHostMatches(u *url.URL, host string) bool {
	if strings.EqualFold(u.Host, host) {
		return true
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		return strings.EqualFold(u.Hostname(), host)
	}
	return false
}

func rejectCrossSite(w http.ResponseWriter, r *http.Request) bool {
	if !isCrossSiteRequest(r) {
		return false
	}
	http.Error(w, "跨站或非 JSON 写请求被拒绝", http.StatusForbidden)
	return true
}
