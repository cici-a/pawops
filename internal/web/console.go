// /console 是运维控制台：审批、机队、事件、脚本、前端上线、上传下载、口令七个视图，
// 外加审批单的批准/拒绝、脚本重跑、文件上传下载/回退、前端包上线/回退这几个动作。
//
// 认证走控制台登录会话（Cookie）；/deploy 与管理端接口仍走 Basic Auth：这里能批危险操作，
// 能看见全部 token 前缀与用户，绝不能接受用户 token 当凭据。数据读写
// 全部走已有包，控制台本身不新增权限路径。
package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"paw/internal/core/approval"
	"paw/internal/core/dbquery"
	"paw/internal/core/fleet"
	"paw/internal/core/querycmd"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
	"paw/internal/cronparse"
	"paw/internal/module"
	"paw/internal/proto"
)

// Node 是节点任务通道。控制台用它取实时数据（目前只有磁盘 df）。
//
// 与模块不同，管理端不经过 dispatch：控制台本身就是管理员入口，能批危险
// 操作、能签发 token，读一份磁盘用量不需要再过一层权限闸门。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// Console 是 /console/ 的处理器。
type Console struct {
	st         *store.Store
	approvals  *approval.Store
	node       Node
	user       string
	sha256     string
	fleetCache *fleet.DiskCache
	db         *dbquery.Service
	deploy     *Deploy
	features   map[string]bool
}

func NewConsole(st *store.Store, adminUser, adminSHA256 string, node Node, dbSvc *dbquery.Service, deploy *Deploy) (*Console, error) {
	if st == nil {
		return nil, errors.New("web: 缺 Store")
	}
	if dbSvc == nil {
		return nil, errors.New("web: 缺数据库服务")
	}
	if adminUser == "" {
		return nil, errors.New("web: 缺管理员用户名")
	}
	if _, err := hexDecode32(adminSHA256); err != nil {
		return nil, err
	}
	ap, err := approval.New(st)
	if err != nil {
		return nil, err
	}
	return &Console{st: st, approvals: ap, node: node, db: dbSvc, deploy: deploy, user: adminUser, sha256: adminSHA256}, nil
}

// Handler 返回挂载到 /console/ 的处理器，自行按路径分发。
func (c *Console) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/console")
		if path == "" || path == "/" {
			if r.Method != http.MethodGet {
				methodNotAllowed(w)
				return
			}
			if _, ok := c.authenticate(r); !ok {
				body, err := consoleAssets.ReadFile("assets/login.html")
				if err != nil {
					http.Error(w, "登录页缺失", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(body)
				return
			}
			c.handlePage(w, r)
			return
		}
		if strings.HasPrefix(path, "/assets/") {
			if r.Method != http.MethodGet {
				methodNotAllowed(w)
				return
			}
			c.handleAsset(w, r, strings.TrimPrefix(path, "/assets/"))
			return
		}
		if path == "/api/auth/login" {
			if rejectCrossSite(w, r) {
				return
			}
			c.handleLogin(w, r)
			return
		}
		id, ok := c.authenticate(r)
		if !ok {
			if strings.HasPrefix(path, "/api/") {
				writeJSONError(w, http.StatusUnauthorized, "需要登录")
			} else {
				http.Error(w, "需要登录", http.StatusUnauthorized)
			}
			return
		}
		if rejectCrossSite(w, r) {
			return
		}
		r = r.WithContext(withIdentity(r.Context(), id))
		switch path {
		case "/api/auth/me":
			c.handleMe(w, r)
			return
		case "/api/auth/logout":
			c.handleLogout(w, r)
			return
		case "/api/auth/change-password":
			c.handleChangePassword(w, r)
			return
		}
		if id.MustChange && !mustChangeAllowed(path) {
			writeJSONError(w, http.StatusForbidden, "首次登录必须先修改密码")
			return
		}
		perm, adminOnly, _ := routeRequirement(r.Method, path)
		if !id.IsAdmin {
			if adminOnly || perm == "" || !rbac.Has(id.Perms, perm) {
				writeJSONError(w, http.StatusForbidden, "没有权限")
				return
			}
		}

		switch {
		case path == "/api/approvals":
			c.handleApprovals(w, r)
		case strings.HasPrefix(path, "/api/approvals/"):
			c.handleApprovalAction(w, r, path)
		case path == "/api/machines":
			c.handleMachines(w, r)
		case path == "/api/fleet/summary":
			c.handleFleetSummary(w, r)
		case path == "/api/container/docker/hosts":
			c.handleContainerHosts(w, r, "docker")
		case path == "/api/container/docker/query":
			c.handleContainerDockerQuery(w, r)
		case path == "/api/container/k8s/hosts":
			c.handleContainerHosts(w, r, "k8s")
		case path == "/api/container/k8s/query":
			c.handleContainerK8sQuery(w, r)
		case path == "/api/db/sources":
			c.handleDBSources(w, r)
		case strings.HasPrefix(path, "/api/db/sources/"):
			c.handleDBSourceAction(w, r, path)
		case path == "/api/db/query":
			c.handleDBQuery(w, r)
		case path == "/api/db/explain":
			c.handleDBExplain(w, r)
		case strings.HasPrefix(path, "/api/machines/"):
			rest := strings.TrimPrefix(path, "/api/machines/")
			if id, ok := strings.CutSuffix(rest, "/processes"); ok && id != "" && !strings.Contains(id, "/") {
				c.handleMachineProcScan(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/disk"); ok && id != "" && !strings.Contains(id, "/") {
				c.handleMachineDisk(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/disk/usage"); ok && id != "" && !strings.Contains(id, "/") {
				c.handleMachineDiskUsage(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/query-perms"); ok && id != "" && !strings.Contains(id, "/") {
				c.handleMachineQueryPerms(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/whitelist"); ok && id != "" && !strings.Contains(id, "/") {
				c.handleMachineWhitelist(w, r, id)
				return
			}
			c.handleMachineDetail(w, r, rest)
		case path == "/api/events":
			c.handleEvents(w, r)
		case path == "/api/scripts":
			c.handleScripts(w, r)
		case path == "/api/scripts/meta":
			c.handleScriptMeta(w, r)
		case path == "/api/scripts/run":
			c.handleScriptRun(w, r)
		case path == "/api/files/settings":
			c.handleFileSettings(w, r)
		case path == "/api/files/backups":
			c.handleFileBackups(w, r)
		case path == "/api/files/restore":
			c.handleFileRestore(w, r)
		case path == "/api/files/upload":
			c.handleFileUpload(w, r)
		case path == "/api/files/download":
			c.handleFileDownload(w, r)
		case path == "/api/fe/state":
			c.handleFeState(w, r)
		case path == "/api/fe/config":
			c.handleFeConfig(w, r)
		case path == "/api/fe/settings":
			c.handleFeSettings(w, r)
		case path == "/api/fe/upload":
			c.handleFeUpload(w, r)
		case path == "/api/fe/rollback":
			c.handleFeRollback(w, r)
		case path == "/api/fe/batch/configs":
			c.handleFeBatchConfigs(w, r)
		case path == "/api/fe/batch/upload":
			c.handleFeBatchUpload(w, r)
		case path == "/api/be/dir/batch/configs":
			c.handleBeDirBatchConfigs(w, r)
		case path == "/api/be/dir/batch/upload":
			c.handleBeDirBatchUpload(w, r)
		case path == "/api/be/file/batch/configs":
			c.handleBeFileBatchConfigs(w, r)
		case path == "/api/be/file/batch/upload":
			c.handleBeFileBatchUpload(w, r)
		case path == "/api/be/dir/state":
			c.handleBeDirState(w, r)
		case path == "/api/be/dir/config":
			c.handleBeDirConfig(w, r)
		case path == "/api/be/dir/settings":
			c.handleBeDirSettings(w, r)
		case path == "/api/be/dir/upload":
			c.handleBeDirUpload(w, r)
		case path == "/api/be/dir/rollback":
			c.handleBeDirRollback(w, r)
		case path == "/api/be/file/state":
			c.handleBeFileState(w, r)
		case path == "/api/be/file/config":
			c.handleBeFileConfig(w, r)
		case path == "/api/be/file/settings":
			c.handleBeFileSettings(w, r)
		case path == "/api/be/file/upload":
			c.handleBeFileUpload(w, r)
		case path == "/api/be/file/rollback":
			c.handleBeFileRollback(w, r)
		case path == "/api/process/config":
			c.handleProcessConfig(w, r)
		case path == "/api/process/start":
			c.handleProcessRun(w, r, "start")
		case path == "/api/process/stop":
			c.handleProcessRun(w, r, "stop")
		case path == "/api/process/batch/configs":
			c.handleProcessBatchConfigs(w, r)
		case path == "/api/process/batch/start":
			c.handleProcessBatchRun(w, r, "start")
		case path == "/api/process/batch/stop":
			c.handleProcessBatchRun(w, r, "stop")
		case path == "/api/tokens":
			c.handleMyTokens(w, r)
		case strings.HasPrefix(path, "/api/tokens/"):
			c.handleMyTokenAction(w, r)
		case path == "/api/accounts":
			c.handleAccounts(w, r)
		case strings.HasPrefix(path, "/api/accounts/"):
			c.handleAccounts(w, r)
		case path == "/api/roles":
			c.handleRoles(w, r)
		case strings.HasPrefix(path, "/api/roles/"):
			c.handleRoles(w, r)
		case path == "/api/deploy/meta":
			c.handleDeployMeta(w, r)
		case path == "/api/deploy/package":
			c.handleDeployPackage(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func consoleMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
}

func (c *Console) handlePage(w http.ResponseWriter, r *http.Request) {
	body, err := consoleAssets.ReadFile("assets/index.html")
	if err != nil {
		http.Error(w, "控制台页面缺失", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

func (c *Console) handleAsset(w http.ResponseWriter, r *http.Request, name string) {
	body, err := consoleAssets.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// parseQueryTime 解析列表查询的时间参数，支持 RFC3339 与 YYYY-MM-DD。
// 日期形式按 UTC 日界处理；结束日期取当天 23:59:59.999999999。
func parseQueryTime(raw string, endOfDay bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("时间格式应为 RFC3339 或 YYYY-MM-DD")
}

// queryTimeRange 解析 from/to 并校验顺序；失败时已写 400。
func queryTimeRange(w http.ResponseWriter, r *http.Request) (time.Time, time.Time, bool) {
	from, err := parseQueryTime(r.URL.Query().Get("from"), false)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "from "+err.Error())
		return time.Time{}, time.Time{}, false
	}
	to, err := parseQueryTime(r.URL.Query().Get("to"), true)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "to "+err.Error())
		return time.Time{}, time.Time{}, false
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		writeJSONError(w, http.StatusBadRequest, "开始时间不能晚于结束时间")
		return time.Time{}, time.Time{}, false
	}
	return from, to, true
}

// ── 审批 ───────────────────────────────────

// approvalRow 在审批单上附带机器的通信 IP，控制台列表直接展示 IP。
type approvalRow struct {
	approval.Approval
	HostIP      string `json:"hostIp"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	SummaryText string `json:"summaryText"`
	CopyText    string `json:"copyText"`
}

func (c *Console) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	from, to, ok := queryTimeRange(w, r)
	if !ok {
		return
	}
	ipQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("ip")))
	machines, merr := c.st.ListMachineRows(r.Context())
	if merr != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	ipByMachine := map[string]string{}
	var machineIDs []string
	if ipQ != "" {
		machineIDs = make([]string, 0)
	}
	for _, m := range machines {
		ipByMachine[m.ID] = m.HostIP
		if ipQ != "" && strings.Contains(strings.ToLower(m.HostIP), ipQ) {
			machineIDs = append(machineIDs, m.ID)
		}
	}
	rows, err := c.approvals.ListFiltered(r.Context(), approval.ListFilter{
		State: approval.State(state), From: from, To: to, MachineIDs: machineIDs, Limit: 200,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列审批单失败")
		return
	}
	out := make([]approvalRow, 0, len(rows))
	for _, a := range rows {
		// 审批列表只用于展示与审批，不需要把 base64 内容或敏感参数返回页面。
		redacted := redactArgsJSON(a.Args)
		digest := digestFromArgs(a.Tool, []byte(a.Args))
		if parseArgs([]byte(a.Args)) == nil {
			digest = digestFromArgs(a.Tool, []byte(redacted))
		}
		a.Args = redacted
		local, utc := formatCopyTimes(a.CreatedAt)
		p := copyPayload{
			Time:       local,
			TimeUtc:    utc,
			Actor:      a.UserID,
			Action:     digest.Action,
			Tool:       a.Tool,
			Machine:    copyMachine{ID: a.MachineID, IP: ipByMachine[a.MachineID]},
			Target:     digest.Target,
			Params:     digest.Params,
			Result:     approvalStateLabel(string(a.State)),
			State:      string(a.State),
			ApprovalID: a.ID,
		}
		if !a.DecidedAt.IsZero() {
			p.DecidedAt, _ = formatCopyTimes(a.DecidedAt)
			p.DecidedBy = a.DecidedBy
		}
		if !a.ExpiresAt.IsZero() {
			p.ExpiresAt, _ = formatCopyTimes(a.ExpiresAt)
		}
		out = append(out, approvalRow{
			Approval:    a,
			HostIP:      ipByMachine[a.MachineID],
			Action:      digest.Action,
			Target:      digest.Target,
			SummaryText: digest.SummaryText,
			CopyText:    copyTextOf(p),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleApprovalAction(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	rest := strings.TrimPrefix(path, "/api/approvals/")
	var id, action string
	if strings.HasSuffix(rest, "/approve") {
		id = strings.TrimSuffix(rest, "/approve")
		action = "approve"
	} else if strings.HasSuffix(rest, "/reject") {
		id = strings.TrimSuffix(rest, "/reject")
		action = "reject"
	} else {
		http.NotFound(w, r)
		return
	}
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}

	var err error
	if action == "approve" {
		err = c.approvals.Approve(r.Context(), id, c.user)
	} else {
		err = c.approvals.Reject(r.Context(), id, c.user)
	}
	if err != nil {
		// 不存在与状态不对都归 409：调用方拿到的是"这张单现在不能这么改"，
		// 具体原因放在 error 文本里，前端直接展示。
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}

	a, ok, err := c.approvals.Get(r.Context(), id)
	if err != nil || !ok {
		writeJSON(w, http.StatusOK, map[string]any{"approvalId": id, "ok": true})
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// ── 机队 ───────────────────────────────────

type machineView struct {
	ID       string `json:"id"`
	IDSource string `json:"idSource"`
	// HostIP 是节点上报的通信 IP（多网卡时是实际出口那块网卡的地址）。
	// 控制台拿它当机器名显示；空则退回 ID。
	HostIP           string   `json:"hostIp"`
	Platform         string   `json:"platform"`
	AgentVersion     string   `json:"agentVersion"`
	Capabilities     []string `json:"capabilities"`
	WhitelistVersion int      `json:"whitelistVersion"`
	AppliedVersion   int      `json:"appliedVersion"`
	EnrolledAt       string   `json:"enrolledAt"`
	LastSeenAt       string   `json:"lastSeenAt"`
}

func (c *Console) handleMachines(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	rows, err := c.st.ListMachineRows(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	ipQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("ip")))
	out := make([]machineView, 0, len(rows))
	for _, m := range rows {
		if ipQ != "" && !strings.Contains(strings.ToLower(m.HostIP), ipQ) {
			continue
		}
		caps := m.Capabilities
		if caps == nil {
			caps = []string{}
		}
		out = append(out, machineView{
			ID:               m.ID,
			IDSource:         m.IDSource,
			HostIP:           m.HostIP,
			Platform:         m.Platform,
			AgentVersion:     m.AgentVersion,
			Capabilities:     caps,
			WhitelistVersion: m.WhitelistVersion,
			AppliedVersion:   m.AppliedVersion,
			EnrolledAt:       m.EnrolledAt,
			LastSeenAt:       m.LastSeenAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// ── 主机详情 ────────────────────────────────

// machineDetail 是主机详情页的全部数据：系统信息 + 一段时间窗内的资源曲线。
type machineDetail struct {
	Machine       machineDetailView `json:"machine"`
	Range         string            `json:"range"`
	WindowSeconds int64             `json:"windowSeconds"`
	Series        []metricSeries    `json:"series"`
}

// machineDetailView 比列表多带白名单与标签，详情页要能看全。
type machineDetailView struct {
	machineView
	Whitelist module.Whitelist `json:"whitelist"`
	// QueryPerms 是"默认权限（查询命令权限）"的摘要：已勾选数 / 总数。
	QueryPerms queryPermsSummary `json:"queryPerms"`
}

// queryPermsSummary 只给计数，勾选明细走 /query-perms 接口。
type queryPermsSummary struct {
	Allowed int `json:"allowed"`
	Total   int `json:"total"`
}

// metricSeries 是一条曲线。Points 是已按目标点数聚合过的桶，不是原始采样。
type metricSeries struct {
	Metric string        `json:"metric"`
	Dim    string        `json:"dim"`
	Unit   string        `json:"unit"`
	Points []metricPoint `json:"points"`
}

type metricPoint struct {
	Ts  int64   `json:"ts"`
	Avg float64 `json:"avg"`
	Min float64 `json:"min"`
	Max float64 `json:"max"`
}

// 曲线的时间窗。默认一周：这是 1 分钟桶的保留期，再往前只剩 5 分钟桶。
const (
	defaultMetricRange = "7d"
	// maxChartPoints 是一条曲线的点数上限。7 天 1 分钟桶是 10080 个点，
	// 直接画既卡浏览器也没意义，聚合到几百个点足够看趋势。
	maxChartPoints = 360
)

var metricRanges = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// metricUnits 只用于显示：% 的指标 y 轴固定 0~100，其余按数据自适应。
var metricUnits = map[string]string{
	"cpu.usage":           "%",
	"mem.used_pct":        "%",
	"swap.used_pct":       "%",
	"disk.used_pct":       "%",
	"disk.inode_pct":      "%",
	"mem.available_bytes": "B",
}

// handleMachineDetail 返回一台机器的系统信息与资源曲线。
func (c *Console) handleMachineDetail(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}

	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = defaultMetricRange
	}
	window, ok := metricRanges[rng]
	if !ok {
		writeJSONError(w, http.StatusBadRequest,
			"range 只支持 1h / 6h / 24h / 7d，收到 "+rng)
		return
	}

	m, found, err := c.st.MachineByID(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}

	caps := m.Capabilities
	if caps == nil {
		caps = []string{}
	}
	detail := machineDetail{
		Machine: machineDetailView{
			machineView: machineView{
				ID:               m.ID,
				IDSource:         m.IDSource,
				HostIP:           m.HostIP,
				Platform:         m.Platform,
				AgentVersion:     m.AgentVersion,
				Capabilities:     caps,
				WhitelistVersion: m.WhitelistVersion,
				AppliedVersion:   m.AppliedVersion,
				EnrolledAt:       m.EnrolledAt,
				LastSeenAt:       m.LastSeenAt,
			},
			Whitelist:  m.Whitelist,
			QueryPerms: queryPermsSummary{Allowed: len(querycmd.Effective(m.QueryPerms)), Total: querycmd.Total()},
		},
		Range:         rng,
		WindowSeconds: int64(window.Seconds()),
	}

	series, err := c.metricSeries(r.Context(), id, window)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读指标失败")
		return
	}
	detail.Series = series
	writeJSON(w, http.StatusOK, detail)
}

// queryPermEntry 是一条可勾选的查询命令及其当前状态。
type queryPermEntry struct {
	Cmd     string `json:"cmd"`
	Label   string `json:"label"`
	Checked bool   `json:"checked"`
}

// queryPermGroup 是一类查询命令。
type queryPermGroup struct {
	Name    string           `json:"name"`
	Entries []queryPermEntry `json:"entries"`
}

// queryPermsState 是查询命令权限的完整状态，GET / PUT 都返回它。
type queryPermsState struct {
	Groups  []queryPermGroup `json:"groups"`
	Allowed int              `json:"allowed"`
	Total   int              `json:"total"`
}

// queryPermsOf 把机器的存储值（nil = 默认全勾）展开成界面要的分组状态。
func queryPermsOf(stored []string) queryPermsState {
	effective := querycmd.Effective(stored)
	on := make(map[string]bool, len(effective))
	for _, c := range effective {
		on[c] = true
	}
	out := queryPermsState{Groups: make([]queryPermGroup, 0, len(querycmd.Catalog)), Total: querycmd.Total()}
	for _, g := range querycmd.Catalog {
		pg := queryPermGroup{Name: g.Name, Entries: make([]queryPermEntry, 0, len(g.Entries))}
		for _, e := range g.Entries {
			checked := on[e.Cmd]
			if checked {
				out.Allowed++
			}
			pg.Entries = append(pg.Entries, queryPermEntry{Cmd: e.Cmd, Label: e.Label, Checked: checked})
		}
		out.Groups = append(out.Groups, pg)
	}
	return out
}

// handleMachineQueryPerms 读写一台机器的查询命令权限。
//
// GET 返回完整勾选状态；PUT 收 {"allowed":["df","ps"]} 整表替换——不是增量，
// 调用方每次提交完整勾选结果，避免"只传改动项"导致的歧义。
func (c *Console) handleMachineQueryPerms(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut, http.MethodPost:
	default:
		consoleMethodNotAllowed(w, "GET, PUT")
		return
	}

	m, found, err := c.st.MachineByID(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}

	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, queryPermsOf(m.QueryPerms))
		return
	}

	var in struct {
		Allowed []string `json:"allowed"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.Allowed == nil {
		writeJSONError(w, http.StatusBadRequest, "allowed 必须是数组（可以是空数组）")
		return
	}
	cmds, err := querycmd.Normalize(in.Allowed)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	summary := "allowed=" + strings.Join(cmds, ",")
	if err := c.auditWrite(r.Context(), "query_perms.set", id, summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，未保存")
		return
	}
	if _, err := c.st.SetQueryPerms(r.Context(), id, cmds); err != nil {
		_ = c.auditWrite(r.Context(), "query_perms.set", id, summary, "error")
		writeJSONError(w, http.StatusInternalServerError, "保存失败")
		return
	}
	if err := c.auditWrite(r.Context(), "query_perms.set", id, summary, "ok"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "保存成功但写审计失败")
		return
	}
	writeJSON(w, http.StatusOK, queryPermsOf(cmds))
}

// diskRow 是 df 的一行。字段与 agent/diskop 对齐，由 JSON 原样传过来。
type diskRow struct {
	Filesystem string `json:"filesystem"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Used       int64  `json:"used"`
	Avail      int64  `json:"avail"`
	UsePct     int    `json:"usePct"`
	MountPoint string `json:"mountPoint"`
}

// diskResult 是磁盘区块的响应。
//
// 节点离线时 Rows 为空且 Error 有值，HTTP 仍是 200：这是"这台机器现在拿不到
// 磁盘信息"，不是控制台接口坏了，前端要能照常把页面画出来。
type diskResult struct {
	Rows        []diskRow `json:"rows"`
	CollectedAt string    `json:"collectedAt,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// diskDeadline 是取 df 的超时。节点在线时是毫秒级，离线时不该让页面等 10 秒。
const diskDeadline = 3 * time.Second

// handleMachineDisk 实时向节点要一份 df。
func (c *Console) handleMachineDisk(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}

	if _, found, err := c.st.MachineByID(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	} else if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}

	res := diskResult{Rows: []diskRow{}}
	if c.node == nil {
		res.Error = "未配置节点通道，取不到磁盘信息"
		writeJSON(w, http.StatusOK, res)
		return
	}

	raw, err := c.node.Run(r.Context(), id, "fs.df", []byte(`{}`), diskDeadline)
	if err != nil {
		res.Error = err.Error()
		writeJSON(w, http.StatusOK, res)
		return
	}
	if _, pending := raw.(proto.Pending); pending {
		res.Error = "节点未在超时内响应（离线？）"
		writeJSON(w, http.StatusOK, res)
		return
	}

	b, err := json.Marshal(raw)
	if err != nil {
		res.Error = "节点结果无法序列化"
		writeJSON(w, http.StatusOK, res)
		return
	}
	var out struct {
		Rows []diskRow `json:"rows"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		res.Error = "节点结果格式不对"
		writeJSON(w, http.StatusOK, res)
		return
	}
	if out.Rows != nil {
		res.Rows = out.Rows
	}
	res.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, res)
}

// metricSeries 按时间窗读一台机器的全部指标，聚合成不超过 maxChartPoints 个桶。
func (c *Console) metricSeries(ctx context.Context, machineID string, window time.Duration) ([]metricSeries, error) {
	to := time.Now()
	from := to.Add(-window)

	// 桶宽按时间窗算，至少 1 分钟（1 分钟桶本身）。
	width := int64(60)
	if span := int64(window.Seconds()); span > 0 {
		if w := (span + maxChartPoints - 1) / maxChartPoints; w > width {
			width = ((w + 59) / 60) * 60
		}
	}

	rows, err := c.st.DB().QueryContext(ctx, `
		SELECT metric, dim, (bucket_ts / ?) * ? AS b,
		       AVG(avg), MIN(min), MAX(max)
		FROM metrics
		WHERE machine_id = ? AND bucket_ts >= ? AND bucket_ts <= ?
		  -- 磁盘改展示 df 的当前快照（见 handleMachineDisk），不拉历史曲线。
		  AND metric NOT LIKE 'disk.%'
		GROUP BY metric, dim, b
		ORDER BY metric, dim, b`,
		width, width, machineID, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []metricSeries{}
	idx := map[string]int{}
	for rows.Next() {
		var (
			metric, dim string
			p           metricPoint
		)
		if err := rows.Scan(&metric, &dim, &p.Ts, &p.Avg, &p.Min, &p.Max); err != nil {
			return nil, err
		}
		key := metric + "\x00" + dim
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, metricSeries{Metric: metric, Dim: dim, Unit: metricUnits[metric]})
		}
		out[i].Points = append(out[i].Points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ── 事件 ───────────────────────────────────

// eventRow 在审计行上附带机器的通信 IP、语义摘要与复制文本。
type eventRow struct {
	store.AuditRow
	HostIP      string `json:"hostIp"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	SummaryText string `json:"summaryText"`
	CopyText    string `json:"copyText"`
}

func (c *Console) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit 必须是正整数")
			return
		}
		limit = n
	}
	from, to, ok := queryTimeRange(w, r)
	if !ok {
		return
	}
	ipQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("ip")))
	machines, merr := c.st.ListMachineRows(r.Context())
	if merr != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	ipByMachine := map[string]string{}
	var machineIDs []string
	if ipQ != "" {
		machineIDs = make([]string, 0)
	}
	for _, m := range machines {
		ipByMachine[m.ID] = m.HostIP
		if ipQ != "" && strings.Contains(strings.ToLower(m.HostIP), ipQ) {
			machineIDs = append(machineIDs, m.ID)
		}
	}
	rows, err := c.st.ListAuditFiltered(r.Context(), store.AuditFilter{
		Limit: limit, From: from, To: to, MachineIDs: machineIDs,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列审计失败")
		return
	}
	apCache := map[string]approval.Approval{}
	out := make([]eventRow, 0, len(rows))
	for _, a := range rows {
		digest := digestFromArgs(a.Tool, []byte(a.ParamsSummary))
		relatedTool := ""
		approvalID := a.ApprovalID
		if approvalID == "" {
			if v, ok := digest.Params["approvalId"].(string); ok {
				approvalID = strings.TrimSpace(v)
			}
		}
		// operation.execute 的审计参数只有审批单号；关联原审批单，才能看出
		// 这次执行实际做了什么操作、目标是什么。
		if a.Tool == "operation.execute" && approvalID != "" {
			ap, ok := apCache[approvalID]
			if !ok {
				if got, exists, gerr := c.approvals.Get(r.Context(), approvalID); gerr == nil && exists {
					ap = got
					apCache[approvalID] = ap
					ok = ap.Tool != ""
				} else {
					apCache[approvalID] = approval.Approval{}
				}
			}
			if ok && ap.Tool != "" {
				inner := digestFromArgs(ap.Tool, []byte(ap.Args))
				digest.Action = "执行审批操作（" + inner.Action + "）"
				digest.Target = inner.Target
				digest.Params = inner.Params
				digest.SummaryText = buildSummaryText(digest)
				relatedTool = ap.Tool
				if a.MachineID == "" {
					a.MachineID = ap.MachineID
				}
			}
		}
		if approvalID != "" {
			a.ApprovalID = approvalID
		}
		local, utc := copyTimesFromString(a.At)
		dur := a.DurationMS
		p := copyPayload{
			Time:        local,
			TimeUtc:     utc,
			Actor:       a.ActorUserID,
			Action:      digest.Action,
			Tool:        a.Tool,
			RelatedTool: relatedTool,
			Machine:     copyMachine{ID: a.MachineID, IP: ipByMachine[a.MachineID]},
			Target:      digest.Target,
			Params:      digest.Params,
			Result:      resultLabel(a.ResultCode),
			ResultCode:  a.ResultCode,
			ApprovalID:  approvalID,
			DurationMs:  &dur,
		}
		out = append(out, eventRow{
			AuditRow:    a,
			HostIP:      ipByMachine[a.MachineID],
			Action:      digest.Action,
			Target:      digest.Target,
			SummaryText: digest.SummaryText,
			CopyText:    copyTextOf(p),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// ── 脚本 ───────────────────────────────────
//
// 脚本来自 crontab 解析（cron_entries），不是控制台上传的。一条脚本 = 一台机
// 上的一个脚本路径；同一条脚本被多个时间点调度时合成一行，调度周期拼在一起。

// scriptView 是脚本列表的一行。
type scriptView struct {
	MachineID   string `json:"machineId"`
	HostIP      string `json:"hostIp"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ScriptPath  string `json:"scriptPath"`
	Dir         string `json:"dir"`
	LogPath     string `json:"logPath"`
	Schedule    string `json:"schedule"`
	Args        string `json:"args"`
}

// handleScripts 列出 crontab 里的脚本，支持按名称与主机（IP）模糊查询。
func (c *Console) handleScripts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}

	rows, err := c.st.ListCronScripts(r.Context(),
		r.URL.Query().Get("name"), r.URL.Query().Get("host"))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列脚本失败")
		return
	}

	out := make([]scriptView, 0, len(rows))
	for _, row := range rows {
		out = append(out, scriptView{
			MachineID:   row.MachineID,
			HostIP:      row.HostIP,
			Name:        row.Name,
			Description: row.Description,
			ScriptPath:  row.ScriptPath,
			Dir:         path.Dir(row.ScriptPath),
			LogPath:     row.LogPath,
			Schedule:    row.Schedule,
			Args:        row.Args,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleScriptMeta 更新脚本描述。只有描述能改，脚本本身来自 crontab 解析。
func (c *Console) handleScriptMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, "PUT")
		return
	}
	var in struct {
		MachineID   string `json:"machineId"`
		ScriptPath  string `json:"scriptPath"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.MachineID == "" || in.ScriptPath == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 与 scriptPath 都不能为空")
		return
	}
	summary := "script=" + in.ScriptPath + " description=" + in.Description
	if err := c.auditWrite(r.Context(), "script.meta.set", in.MachineID, summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，未保存")
		return
	}
	if err := c.st.UpsertScriptMeta(r.Context(), in.MachineID, in.ScriptPath, in.Description); err != nil {
		_ = c.auditWrite(r.Context(), "script.meta.set", in.MachineID, summary, "error")
		writeJSONError(w, http.StatusInternalServerError, "保存描述失败")
		return
	}
	if err := c.auditWrite(r.Context(), "script.meta.set", in.MachineID, summary, "ok"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "保存成功但写审计失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleScriptRun 重跑一条脚本：节点上 cd 脚本目录，bash 脚本名 传参，
// 输出追加到 ./log/脚本名_yyyymmdd.log。
//
// 只允许跑这台机器 crontab 里解析出来的脚本——scriptPath 必须真的出现在
// cron_entries 里，不能拿控制台当任意命令入口。
func (c *Console) handleScriptRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		MachineID  string `json:"machineId"`
		ScriptPath string `json:"scriptPath"`
		Args       string `json:"args"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.MachineID == "" || in.ScriptPath == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 与 scriptPath 都不能为空")
		return
	}

	exists, err := c.st.CronScriptExists(r.Context(), in.MachineID, in.ScriptPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "查脚本失败")
		return
	}
	if !exists {
		writeJSONError(w, http.StatusNotFound, "这台机器的 crontab 里没有这条脚本: "+in.ScriptPath)
		return
	}

	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道，跑不了脚本")
		return
	}

	args, err := cronparse.SplitArgs(in.Args)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "参数格式错误: "+err.Error())
		return
	}
	runAs, err := c.st.CronScriptRunAs(r.Context(), in.MachineID, in.ScriptPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	payload, err := json.Marshal(proto.ScriptRerunIn{
		Dir:    path.Dir(in.ScriptPath),
		Script: path.Base(in.ScriptPath),
		Args:   args,
		RunAs:  runAs,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "构造请求失败")
		return
	}
	summary := "script=" + in.ScriptPath + " args=" + in.Args
	if err := c.auditWrite(r.Context(), "script.run", in.MachineID, summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，未执行")
		return
	}

	raw, err := c.node.Run(r.Context(), in.MachineID, "script.rerun", payload, 10*time.Second)
	if err != nil {
		_ = c.auditWrite(r.Context(), "script.run", in.MachineID, summary, "error")
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, pending := raw.(proto.Pending); pending {
		_ = c.auditWrite(r.Context(), "script.run", in.MachineID, summary, "error")
		writeJSONError(w, http.StatusGatewayTimeout, "节点未在超时内响应（离线？）")
		return
	}

	b, err := json.Marshal(raw)
	if err != nil {
		_ = c.auditWrite(r.Context(), "script.run", in.MachineID, summary, "error")
		writeJSONError(w, http.StatusInternalServerError, "节点结果无法序列化")
		return
	}
	if err := c.auditWrite(r.Context(), "script.run", in.MachineID, summary, "ok"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "执行成功但写审计失败")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}
func isNoSuchTable(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "no such table")
}

// ── 口令与用户 ─────────────────────────────

// tokenView 刻意不包含 hash：控制台只负责"认出是哪条 token"，
// 密文与指纹都不该离开存储层。
type tokenView struct {
	TokenID   string `json:"tokenId"`
	Name      string `json:"name"`
	Prefix    string `json:"prefix"`
	UserID    string `json:"userId"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	Revoked   bool   `json:"revoked"`
}

func (c *Console) handleTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	rows, err := c.st.ListTokens(r.Context(), "")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列 token 失败")
		return
	}
	out := make([]tokenView, 0, len(rows))
	for _, t := range rows {
		v := tokenView{
			TokenID: t.ID,
			Name:    t.Name,
			Prefix:  t.Prefix,
			UserID:  t.UserID,
			Revoked: t.Revoked,
		}
		if !t.CreatedAt.IsZero() {
			v.CreatedAt = t.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
		}
		if !t.ExpiresAt.IsZero() {
			v.ExpiresAt = t.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00")
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}
