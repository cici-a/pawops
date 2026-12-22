// adminauth 是管理端的 Basic Auth 校验，/deploy 与 /admin 共用。
//
// 管理端认证与用户 token 是完全分离的两条路径：Basic Auth 只认配置里的
// 管理员口令，不认任何 token。把 token 当 Basic 口令传进来必须被拒——
// 两条路径一旦混用，"这个口令能做什么"就说不清了。
package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
)

// checkAdminBasic 校验 Basic Auth。口令按 SHA-256 比，且用常量时间比较：
// 逐字节短路比较会把"前几位对不对"泄漏成响应时间差。
func checkAdminBasic(r *http.Request, user, sha256hex string) bool {
	u, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(pass))
	want, err := hexDecode32(sha256hex)
	if err != nil {
		// 坏配置不该变成"谁都能进"。
		return false
	}
	return subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1 &&
		subtle.ConstantTimeCompare(sum[:], want[:]) == 1
}
