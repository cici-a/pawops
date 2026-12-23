(function () {
  "use strict";

  var views = ["approvals", "machines", "deploy", "events", "scripts", "processes", "fe", "be", "container", "db", "files", "tokens", "profile", "accounts", "roles"];
  var loaders = {
    approvals: loadApprovals,
    machines: loadMachines,
    deploy: loadDeploy,
    events: loadEvents,
    scripts: function () { loadScriptHosts(); loadScripts(); },
    processes: loadProcesses,
    fe: loadFe,
    be: loadBe,
    container: loadContainer,
    db: loadDb,
    files: loadFiles,
    tokens: loadTokens,
    profile: loadProfile,
    accounts: loadAccounts,
    roles: loadRoles
  };
  var current = "approvals";
  var me = { userId: "", isAdmin: false, perms: [], mustChangePassword: false, diskUsage: true, procScan: true, sessionIdleSeconds: 14400 };
  var MENUS = [
    { key: "approvals", label: "审批管理" },
    { key: "machines", label: "主机信息" },
    { key: "events", label: "事件管理" },
    { key: "scripts", label: "脚本管理" },
    { key: "processes", label: "进程管理" },
    { key: "fe", label: "前端上线" },
    { key: "be", label: "后端上线" },
    { key: "container", label: "容器管理" },
    { key: "db", label: "数据库管理" },
    { key: "files", label: "上传下载" },
    { key: "tokens", label: "口令管理" }
  ];
  var machineId = null;
  var machineRange = "7d";
  var diskUsageMachine = null;
  var diskUsageJobId = null;
  var diskUsageTimer = null;
  var diskUsagePollCount = 0;
  var diskUsageBusy = false;
  var diskUsageTab = "dirs";
  var diskUsageResult = null;
  var diskUsageMount = "";
  var diskUsageMounts = [];
  var diskUsageMountsLoaded = false;
  var diskUsageCaps = null;
  var procScanMachine = null;
  var procScanBusy = false;
  var procScanResult = null;
  var procScanCaps = null;
  var procScanSeq = 0;

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "text") node.textContent = attrs[k];
        else if (k === "class") node.className = attrs[k];
        else if (k.indexOf("on") === 0) node.addEventListener(k.slice(2), attrs[k]);
        else node.setAttribute(k, attrs[k]);
      });
    }
    (children || []).forEach(function (c) {
      if (c == null) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function badge(value) {
    var cls = "badge badge-" + String(value || "").replace(/[^a-z0-9_-]/gi, "").toLowerCase();
    var label = value === "important" ? "重要" : (value == null ? "" : String(value));
    return el("span", { class: cls, text: label });
  }

  function panel(node) {
    var wrap = el("div", { class: "table-wrap" }, [node]);
    return wrap;
  }

  function empty(msg) {
    return el("div", { class: "empty", text: msg });
  }

  function errorBox(msg) {
    return el("div", { class: "error-note", text: msg });
  }

  function table(headers, rows) {
    var thead = el("thead", null, [
      el("tr", null, headers.map(function (h) { return el("th", { scope: "col", text: h }); }))
    ]);
    var tbody = el("tbody", null, rows);
    return el("table", null, [thead, tbody]);
  }

  var loginRedirecting = false;
  function redirectToLogin() {
    if (loginRedirecting) return;
    loginRedirecting = true;
    stopIdleWatch();
    location.href = "/console";
  }

  function getJSON(url, opts) {
    opts = opts || {};
    var headers = { "Accept": "application/json", "X-Paw-Activity": "1" };
    if (opts.headers) {
      Object.keys(opts.headers).forEach(function (k) {
        headers[k] = opts.headers[k];
      });
    }
    var init = Object.assign({}, opts, {
      credentials: "same-origin",
      headers: headers
    });
    return fetch(url, init).then(function (res) {
      if (res.status === 401) {
        redirectToLogin();
        throw new Error("登录已过期，请重新登录");
      }
      return res.json().catch(function () { return null; }).then(function (body) {
        if (!res.ok) {
          var msg = body && body.error ? body.error : ("请求失败 (" + res.status + ")");
          if (body && body.layer) msg = "[" + body.layer + "] " + msg;
          throw new Error(msg);
        }
        return body;
      });
    });
  }

  // ── 空闲自动退出（默认 4 小时无操作） ─────────────
  var IDLE_TIMEOUT_MS = 4 * 60 * 60 * 1000;
  var idleTimer = null;
  var idleListenersBound = false;
  var lastActivity = Date.now();
  var idleLoggingOut = false;

  function idleTimeoutMs() {
    var secs = Number(me && me.sessionIdleSeconds);
    if (isFinite(secs) && secs > 0) return secs * 1000;
    return IDLE_TIMEOUT_MS;
  }

  function markActivity() {
    lastActivity = Date.now();
  }

  function checkIdle() {
    if (idleLoggingOut) return;
    if (Date.now() - lastActivity >= idleTimeoutMs()) autoLogout();
  }

  function bindIdleListeners() {
    if (idleListenersBound) return;
    idleListenersBound = true;
    ["mousemove", "mousedown", "keydown", "wheel", "touchstart", "input", "scroll"].forEach(function (ev) {
      document.addEventListener(ev, markActivity, { passive: true });
    });
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) checkIdle();
    });
  }

  function stopIdleWatch() {
    if (idleTimer) {
      clearInterval(idleTimer);
      idleTimer = null;
    }
  }

  function startIdleWatch() {
    bindIdleListeners();
    lastActivity = Date.now();
    if (idleTimer) return;
    idleTimer = setInterval(checkIdle, 30000);
  }

  function autoLogout() {
    if (idleLoggingOut) return;
    idleLoggingOut = true;
    stopIdleWatch();
    fetch("/console/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: "{}"
    }).catch(function () {}).then(function () {
      location.href = "/console";
    });
  }

  function setBody(id, node) {
    var box = document.getElementById(id);
    box.textContent = "";
    box.appendChild(node);
  }

  function openFormModal(id) {
    var m = document.getElementById(id);
    if (m) m.hidden = false;
  }

  function closeFormModal(id) {
    var m = document.getElementById(id);
    if (m) m.hidden = true;
  }

  function setFormModalResult(id, msg, isErr) {
    var box = document.getElementById(id);
    if (!box) return;
    box.textContent = "";
    if (!msg) return;
    if (isErr) box.appendChild(errorBox(msg));
    else box.appendChild(el("div", { class: "chart-latest mono", text: msg }));
  }

  function fmtTime(s) {
    if (!s || String(s).indexOf("0001-01-01") === 0) return "—";
    var d = new Date(s);
    if (isNaN(d.getTime())) return s;
    return d.toLocaleString();
  }

  var toastTimer = null;
  function toast(msg) {
    var node = document.getElementById("console-toast");
    if (!node) {
      node = el("div", { id: "console-toast", class: "toast", role: "status", "aria-live": "polite" });
      document.body.appendChild(node);
    }
    node.textContent = msg;
    node.classList.add("is-visible");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.classList.remove("is-visible"); }, 1500);
  }

  function fallbackCopy(text) {
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-1000px";
      ta.style.left = "-1000px";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, text.length);
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      if (ok) resolve(); else reject(new Error("copy failed"));
    });
  }

  function copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { return fallbackCopy(text); });
    }
    return fallbackCopy(text);
  }

  function copyCell(copyText, displayText) {
    var text = copyText || displayText || "";
    return el("div", {
      class: "args copy-cell",
      title: "点击复制",
      text: displayText || copyText || "—",
      onclick: function (ev) {
        ev.stopPropagation();
        copyToClipboard(text).then(function () {
          toast("已复制");
        }, function () {
          toast("复制失败");
        });
      }
    });
  }
  function appendQueryTimeRange(q, fromId, toId) {
    var f = document.getElementById(fromId);
    var t = document.getElementById(toId);
    if (f && f.value) q.push("from=" + encodeURIComponent(new Date(f.value + "T00:00:00").toISOString()));
    if (t && t.value) q.push("to=" + encodeURIComponent(new Date(t.value + "T23:59:59.999").toISOString()));
  }

  function loadApprovals() {
    var box = document.getElementById("approvals-body");
    box.textContent = "加载中…";
    var q = [];
    var ip = document.getElementById("approvals-q-ip").value.trim();
    if (ip) q.push("ip=" + encodeURIComponent(ip));
    appendQueryTimeRange(q, "approvals-q-from", "approvals-q-to");
    getJSON("/console/api/approvals" + (q.length ? "?" + q.join("&") : "")).then(function (rows) {
      if (!Array.isArray(rows) || rows.length === 0) {
        setBody("approvals-body", empty(q.length ? "没有匹配的审批单" : "暂无审批单"));
        return;
      }
      var trs = rows.map(function (a) {
        var actions = null;
        if (a.state === "pending") {
          actions = el("div", { class: "actions" }, [
            el("button", {
              type: "button",
              class: "btn-approve",
              text: "批准",
              onclick: function () { decide(a.approvalId, "approve"); }
            }),
            el("button", {
              type: "button",
              class: "btn-reject",
              text: "拒绝",
              onclick: function () { decide(a.approvalId, "reject"); }
            })
          ]);
        }
        return el("tr", null, [
          el("td", null, [el("span", { class: "mono", text: a.approvalId })]),
          el("td", null, [el("span", { class: "mono", text: a.tool })]),
          el("td", null, [el("span", { class: "mono", text: a.hostIp || a.machineId })]),
          el("td", null, [badge(a.state)]),
          el("td", { text: fmtTime(a.createdAt) }),
          el("td", null, [copyCell(a.copyText, a.summaryText || a.args || "{}")]),
          el("td", null, [actions || el("span", { class: "path", text: "—" })])
        ]);
      });
      setBody("approvals-body", panel(table(
        ["ID", "工具", "机器 IP", "状态", "创建时间", "参数摘要", "操作"], trs
      )));
    }).catch(function (err) {
      setBody("approvals-body", errorBox(err.message));
    });
  }

  function decide(id, action) {
    var url = "/console/api/approvals/" + encodeURIComponent(id) + "/" + action;
    getJSON(url, { method: "POST" }).then(function () {
      loadApprovals();
    }).catch(function (err) {
      setBody("approvals-body", errorBox(err.message));
    });
  }

  // 机队汇总监控：CPU / 内存 / 磁盘三个维度的使用率排名，默认降序。
  var fleetSummary = null;
  var fleetSummarySeq = 0;
  var fleetSort = { cpu: "desc", mem: "desc", disk: "desc" };
  var fleetDiskExcludeSystem = false;

  function loadFleetSummary(keepContent) {
    var box = document.getElementById("machines-summary");
    if (!box) return;
    if (!keepContent) box.textContent = "加载中…";
    var url = "/console/api/fleet/summary" + (fleetDiskExcludeSystem ? "?diskExcludeSystem=1" : "");
    var seq = ++fleetSummarySeq;
    getJSON(url).then(function (data) {
      if (seq !== fleetSummarySeq) return;
      fleetSummary = data || {};
      renderFleetSummary();
    }).catch(function (err) {
      if (seq !== fleetSummarySeq) return;
      box.textContent = "";
      box.appendChild(errorBox(err.message));
    });
  }

  function renderFleetSummary() {
    var box = document.getElementById("machines-summary");
    if (!box) return;
    var data = fleetSummary || {};
    var diskTitle = fleetDiskExcludeSystem
      ? "磁盘使用率（取最高目录，已排除系统挂载）"
      : "磁盘使用率（取最高目录）";
    var dims = [
      { key: "cpu", title: "CPU 使用率" },
      { key: "mem", title: "内存使用率" },
      { key: "disk", title: diskTitle }
    ];
    box.textContent = "";
    dims.forEach(function (dim) {
      var list = (data[dim.key] || []).slice();
      var dir = fleetSort[dim.key] || "desc";
      list.sort(function (a, b) {
        var av = a.value == null ? null : a.value;
        var bv = b.value == null ? null : b.value;
        if ((av == null) !== (bv == null)) return av == null ? 1 : -1;
        if (av == null || av === bv) return 0;
        return dir === "asc" ? av - bv : bv - av;
      });
      var rank = 0;
      var trs = list.map(function (e) {
        var has = e.value != null;
        if (has) rank++;
        return el("tr", null, [
          el("td", { class: "num", text: has ? String(rank) : "—" }),
          el("td", null, [el("a", {
            class: "mono link",
            href: "#machine/" + encodeURIComponent(e.machineId),
            text: e.hostIp || e.machineId
          })]),
          el("td", { class: "num mono", text: has ? Number(e.value).toFixed(1) + "%" + (e.dim ? "（" + e.dim + "）" : "") : "—" })
        ]);
      });
      if (!trs.length) {
        trs.push(el("tr", null, [el("td", { colspan: "3", class: "empty", text: "暂无机器" })]));
      }
      var actions = [];
      if (dim.key === "disk") {
        actions.push(el("button", {
          type: "button",
          class: "btn-quiet sort-btn" + (fleetDiskExcludeSystem ? " is-active" : ""),
          text: "排除系统目录",
          title: "排除系统挂载目录（/、/boot、/var、/usr、/opt、/home 等）",
          "aria-pressed": fleetDiskExcludeSystem ? "true" : "false",
          onclick: function () {
            fleetDiskExcludeSystem = !fleetDiskExcludeSystem;
            loadFleetSummary(true);
          }
        }));
      }
      actions.push(el("button", {
        type: "button",
        class: "btn-quiet sort-btn",
        text: dir === "desc" ? "降序 ↓" : "升序 ↑",
        title: "点击切换使用率排序方向",
        onclick: function () {
          fleetSort[dim.key] = fleetSort[dim.key] === "desc" ? "asc" : "desc";
          renderFleetSummary();
        }
      }));
      var card = el("div", { class: "summary-card" }, [
        el("div", { class: "chart-head" }, [
          el("span", { class: "chart-title", text: dim.title }),
          el("div", { class: "chart-actions" }, actions)
        ]),
        panel(table(["排名", "主机 IP", "使用量"], trs))
      ]);
      box.appendChild(card);
    });
  }

  function loadMachines() {
    loadFleetSummary();
    var box = document.getElementById("machines-body");
    box.textContent = "加载中…";
    var ip = document.getElementById("machines-q-ip").value.trim();
    getJSON("/console/api/machines" + (ip ? "?ip=" + encodeURIComponent(ip) : "")).then(function (rows) {
      if (!Array.isArray(rows) || rows.length === 0) {
        setBody("machines-body", empty(ip ? "没有匹配的机器" : "暂无已登记机器"));
        return;
      }
      var trs = rows.map(function (m) {
        return el("tr", null, [
          el("td", null, [el("a", { class: "mono link", href: "#machine/" + encodeURIComponent(m.id), text: m.hostIp || m.id })]),
          el("td", { text: m.platform }),
          el("td", null, [el("span", { class: "mono", text: m.agentVersion })]),
          el("td", { text: fmtTime(m.lastSeenAt) }),
          el("td", { text: fmtTime(m.enrolledAt) }),
          el("td", null, [el("span", { class: "path", text: (m.capabilities || []).join(", ") || "—" })]),
          el("td", null, [el("span", { class: "mono", text: (m.appliedVersion || 0) + "/" + (m.whitelistVersion || 0) })])
        ]);
      });
      setBody("machines-body", panel(table(
        ["机器", "平台", "Agent 版本", "最后心跳", "登记时间", "能力", "白名单版本"], trs
      )));
    }).catch(function (err) {
      setBody("machines-body", errorBox(err.message));
    });
  }

  var eventsOnlyResults = true;

  function loadEvents() {
    var box = document.getElementById("events-body");
    box.textContent = "加载中…";
    var q = ["limit=100"];
    var ip = document.getElementById("events-q-ip").value.trim();
    if (ip) q.push("ip=" + encodeURIComponent(ip));
    appendQueryTimeRange(q, "events-q-from", "events-q-to");
    getJSON("/console/api/events?" + q.join("&")).then(function (rows) {
      if (!Array.isArray(rows) || rows.length === 0) {
        setBody("events-body", empty(q.length > 1 ? "没有匹配的审计事件" : "暂无审计事件"));
        return;
      }
      var list = eventsOnlyResults
        ? rows.filter(function (e) { return e.resultCode !== "started"; })
        : rows;
      if (list.length === 0) {
        setBody("events-body", empty(q.length > 1 ? "没有匹配的结果事件" : "暂无结果事件（已隐藏开始执行记录）"));
        return;
      }
      var trs = list.map(function (e) {
        var attrs = e.resultCode === "important" ? { class: "event-important" } : null;
        return el("tr", attrs, [
          el("td", { text: fmtTime(e.at) }),
          el("td", null, [el("span", { class: "mono", text: e.actorUserId })]),
          el("td", null, [el("span", { class: "mono", text: e.tool })]),
          el("td", null, [el("span", { class: "mono", text: e.hostIp || e.machineId || "—" })]),
          el("td", null, [badge(e.resultCode)]),
          el("td", null, [copyCell(e.copyText, e.summaryText || e.paramsSummary || "")]),
          el("td", null, [el("span", { class: "mono", text: e.approvalId || "—" })]),
          el("td", { text: (e.durationMs == null ? "—" : e.durationMs + " ms") })
        ]);
      });
      setBody("events-body", panel(table(
        ["时间", "操作者", "工具", "机器 IP", "结果", "参数摘要", "审批单", "耗时"], trs
      )));
    }).catch(function (err) {
      setBody("events-body", errorBox(err.message));
    });
  }

  // ── 容器管理 ──────────────────────────────

  var containerTab = "docker";
  var containerHosts = [];
  var containerSelected = "";

  function containerTagName() {
    return containerTab === "k8s" ? "container.k8s" : "container.docker";
  }

  function loadContainer() {
    Array.prototype.forEach.call(
      document.querySelectorAll("#container-tabs button[data-container-tab]"),
      function (b) {
        b.classList.toggle("is-active", b.getAttribute("data-container-tab") === containerTab);
      }
    );
    var df = document.getElementById("container-docker-form");
    var kf = document.getElementById("container-k8s-form");
    if (df) df.hidden = containerTab !== "docker";
    if (kf) kf.hidden = containerTab !== "k8s";
    var note = document.getElementById("container-tag-note");
    if (note) note.textContent = containerTagName();
    loadContainerHosts();
  }

  function loadContainerHosts() {
    var box = document.getElementById("container-hosts");
    if (!box) return;
    box.textContent = "加载中…";
    var ip = document.getElementById("container-hosts-q-ip").value.trim();
    getJSON("/console/api/container/" + containerTab + "/hosts" + (ip ? "?ip=" + encodeURIComponent(ip) : "")).then(function (rows) {
      containerHosts = Array.isArray(rows) ? rows : [];
      var exists = containerHosts.some(function (h) { return h.machineId === containerSelected; });
      if (!exists) containerSelected = containerHosts.length ? containerHosts[0].machineId : "";
      renderContainerHosts();
    }).catch(function (err) {
      setBody("container-hosts", errorBox(err.message));
    });
  }

  function renderContainerHosts() {
    var note = document.getElementById("container-selected-note");
    if (!containerHosts.length) {
      var ipInput = document.getElementById("container-hosts-q-ip");
      var filtering = !!(ipInput && ipInput.value.trim());
      setBody("container-hosts", empty(filtering ? "没有匹配的主机" : "暂无满足 " + containerTagName() + " 标签的主机（等待客户端探测上报）"));
      if (note) note.textContent = "未选择主机";
      return;
    }
    var trs = containerHosts.map(function (h) {
      var d = h.detail || {};
      var attrs = h.machineId === containerSelected ? { class: "container-host-selected" } : null;
      return el("tr", attrs, [
        el("td", null, [el("span", { class: "mono", text: h.hostIp || h.machineId || "—" })]),
        el("td", null, [el("span", { class: "mono", text: h.machineId })]),
        el("td", null, [el("span", { class: "mono", text: h.tag })]),
        el("td", { text: d.version || "—" }),
        el("td", { text: fmtTime(d.checkedAt) }),
        el("td", { text: fmtTime(h.updatedAt) }),
        el("td", null, [el("button", {
          type: "button",
          class: "btn-quiet",
          text: h.machineId === containerSelected ? "已选择" : "选择",
          onclick: function () { containerSelected = h.machineId; renderContainerHosts(); }
        })])
      ]);
    });
    setBody("container-hosts", panel(table(
      ["主机 IP", "machineId", "标签", "版本", "最近检查", "服务端更新时间", "操作"], trs
    )));
    var sel = containerHosts.filter(function (h) { return h.machineId === containerSelected; })[0];
    if (note) note.textContent = sel ? "已选 " + (sel.hostIp || sel.machineId) + " (" + sel.machineId + ")" : "未选择主机";
  }

  function runContainerQuery(kind) {
    var resultBox = document.getElementById("container-result");
    var out = document.getElementById("container-output");
    var btn = document.getElementById(kind === "docker" ? "container-docker-run" : "container-k8s-run");
    if (!containerSelected) {
      setBody("container-result", errorBox("请先选择一台带标签的主机"));
      if (out) out.hidden = true;
      return;
    }
    var body = { machineId: containerSelected };
    if (kind === "docker") {
      body.op = document.getElementById("container-docker-op").value;
      body.container = document.getElementById("container-docker-container").value.trim();
    } else {
      body.op = document.getElementById("container-k8s-op").value;
      body.namespace = document.getElementById("container-k8s-ns").value.trim();
      body.allNamespaces = !!document.getElementById("container-k8s-all").checked;
      body.resource = document.getElementById("container-k8s-resource").value.trim();
      body.name = document.getElementById("container-k8s-name").value.trim();
      body.pod = document.getElementById("container-k8s-pod").value.trim();
      body.containerName = document.getElementById("container-k8s-container").value.trim();
    }
    if (out) out.hidden = true;
    setBody("container-result", el("div", { class: "chart-latest mono", text: "查询中…" }));
    if (btn) btn.disabled = true;
    getJSON("/console/api/container/" + kind + "/query", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var status = kind + " " + res.op + " · 退出码 " + res.exitCode + " · 耗时 " +
        (res.durationMs == null ? "—" : res.durationMs + " ms");
      if (res.truncated) status += " · 输出已截断";
      if (res.timedOut) status += " · 超时";
      if (res.command && res.command.length) status += " · 命令: " + res.command.join(" ");
      setBody("container-result", el("div", { class: "container-status mono", text: status }));
      var text = (res.stdout || "") + (res.stderr ? (res.stdout ? "\n" : "") + "[stderr]\n" + res.stderr : "");
      out.textContent = text || "（无输出）";
      out.hidden = false;
    }).catch(function (err) {
      setBody("container-result", errorBox(err.message));
    }).then(function () {
      if (btn) btn.disabled = false;
    });
  }


  // 数据库类型筛选：可输入模糊过滤，也可从下拉列表选择。
  var dialectOptions = ["mysql", "postgres", "oracle"];

  function initDialectCombo() {
    var input = document.getElementById("db-sources-q-dialect");
    var menu = document.getElementById("db-sources-q-dialect-menu");
    if (!input || !menu) return;
    function closeMenu() {
      menu.hidden = true;
      input.setAttribute("aria-expanded", "false");
    }
    function openMenu(all) {
      var q = input.value.trim().toLowerCase();
      var items = dialectOptions.filter(function (d) { return all || !q || d.indexOf(q) >= 0; });
      menu.textContent = "";
      if (!items.length) {
        menu.appendChild(el("div", { class: "combo-empty", text: "没有匹配的类型" }));
      } else {
        items.forEach(function (d, i) {
          menu.appendChild(el("button", {
            type: "button",
            class: "combo-item" + (i === 0 ? " is-active" : ""),
            role: "option",
            text: d,
            onclick: function () {
              input.value = d;
              closeMenu();
              input.focus();
            }
          }));
        });
      }
      menu.hidden = false;
      input.setAttribute("aria-expanded", "true");
    }
    input.addEventListener("focus", function () { openMenu(true); });
    input.addEventListener("input", function () { openMenu(false); });
    input.addEventListener("keydown", function (ev) {
      var items = Array.prototype.slice.call(menu.querySelectorAll(".combo-item"));
      var idx = items.findIndex(function (b) { return b.classList.contains("is-active"); });
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        if (!items.length) return;
        var next = ev.key === "ArrowDown" ? (idx + 1) % items.length : (idx <= 0 ? items.length - 1 : idx - 1);
        items.forEach(function (b, i) { b.classList.toggle("is-active", i === next); });
        items[next].scrollIntoView({ block: "nearest" });
      } else if (ev.key === "Enter" && idx >= 0) {
        ev.preventDefault();
        items[idx].click();
      } else if (ev.key === "Escape") {
        closeMenu();
      }
    });
    document.addEventListener("click", function (ev) {
      var combo = input.closest(".combo");
      if (combo && !combo.contains(ev.target)) closeMenu();
    });
  }

  // ── 数据库管理 ────────────────────────────

  var dbTab = "sources";
  var dbSources = [];
  var dbQuerySources = [];
  var dbEditId = "";

  function loadDb() {
    Array.prototype.forEach.call(
      document.querySelectorAll("#db-tabs button[data-db-tab]"),
      function (b) {
        b.classList.toggle("is-active", b.getAttribute("data-db-tab") === dbTab);
      }
    );
    var sp = document.getElementById("db-sources-panel");
    var qp = document.getElementById("db-query-panel");
    if (sp) sp.hidden = dbTab !== "sources";
    if (qp) qp.hidden = dbTab !== "query";
    loadDbSources();
  }

  function loadDbSources() {
    var box = document.getElementById("db-sources");
    if (box) box.textContent = "加载中…";
    var q = [];
    var address = document.getElementById("db-sources-q-address").value.trim();
    var dialect = document.getElementById("db-sources-q-dialect").value.trim();
    if (address) q.push("address=" + encodeURIComponent(address));
    if (dialect) q.push("dialect=" + encodeURIComponent(dialect));
    getJSON("/console/api/db/sources" + (q.length ? "?" + q.join("&") : "")).then(function (res) {
      dbSources = (res && res.sources) || [];
      renderDbSources();
    }).catch(function (err) {
      if (box) setBody("db-sources", errorBox(err.message));
    });
    getJSON("/console/api/db/sources").then(function (res) {
      dbQuerySources = (res && res.sources) || [];
      renderDbSourceOptions();
    }).catch(function () {});
  }

  function renderDbSourceOptions() {
    var sel = document.getElementById("db-query-source");
    if (!sel) return;
    var prev = sel.value;
    sel.textContent = "";
    dbQuerySources.forEach(function (s) {
      var opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = s.name + " (" + s.dialect + " · " + s.host + ":" + s.port + ")" + (s.enabled ? "" : " [已禁用]");
      sel.appendChild(opt);
    });
    if (dbQuerySources.some(function (s) { return s.id === prev; })) sel.value = prev;
    else if (dbQuerySources.length) sel.value = dbQuerySources[0].id;
  }

  function renderDbSources() {
    var address = document.getElementById("db-sources-q-address").value.trim();
    var dialect = document.getElementById("db-sources-q-dialect").value.trim();
    var filtering = !!(address || dialect);
    var note = document.getElementById("db-source-note");
    if (note) note.textContent = (filtering ? "匹配 " : "共 ") + dbSources.length + " 个数据源";
    var box = document.getElementById("db-sources");
    if (!box) return;
    if (!dbSources.length) {
      setBody("db-sources", empty(filtering ? "没有匹配的数据源" : "还没有配置数据源，请点击右上角“新增数据源”"));
      return;
    }
    var trs = dbSources.map(function (s) {
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: s.name })]),
        el("td", { text: s.dialect }),
        el("td", null, [el("span", { class: "mono", text: s.host + ":" + s.port })]),
        el("td", { text: s.database }),
        el("td", { text: s.username }),
        el("td", { text: s.tlsMode || "disable" }),
        el("td", { text: s.enabled ? "启用" : "禁用" }),
        el("td", null, [
          el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () { editDbSource(s); } }),
          el("button", { type: "button", class: "btn-quiet", text: "测试", onclick: function () { testDbSource(s.id); } }),
          el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () { deleteDbSource(s.id); } })
        ])
      ]);
    });
    setBody("db-sources", panel(table(
      ["名称", "类型", "地址", "库/服务", "用户名", "TLS", "状态", "操作"], trs
    )));
  }

  function dbDefaultPort(dialect) {
    if (dialect === "postgres") return "5432";
    if (dialect === "oracle") return "1521";
    return "3306";
  }

  function editDbSource(s) {
    dbEditId = s.id;
    document.getElementById("db-cfg-name").value = s.name || "";
    document.getElementById("db-cfg-dialect").value = s.dialect || "mysql";
    document.getElementById("db-cfg-host").value = s.host || "";
    document.getElementById("db-cfg-port").value = s.port || "";
    document.getElementById("db-cfg-database").value = s.database || "";
    document.getElementById("db-cfg-username").value = s.username || "";
    document.getElementById("db-cfg-password").value = "";
    document.getElementById("db-cfg-password").placeholder = "留空则保持原密码";
    document.getElementById("db-cfg-tls").value = s.tlsMode || "disable";
    document.getElementById("db-cfg-enabled").checked = !!s.enabled;
    document.getElementById("db-cfg-save").textContent = "保存修改";
    document.getElementById("db-cfg-modal-title").textContent = "编辑数据源";
    setFormModalResult("db-cfg-modal-result", "", false);
    openFormModal("db-cfg-modal");
  }

  function resetDbForm() {
    dbEditId = "";
    ["db-cfg-name", "db-cfg-host", "db-cfg-database", "db-cfg-username", "db-cfg-password"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.value = "";
    });
    document.getElementById("db-cfg-dialect").value = "mysql";
    document.getElementById("db-cfg-port").value = dbDefaultPort("mysql");
    document.getElementById("db-cfg-password").placeholder = "密码（编辑留空则不变）";
    document.getElementById("db-cfg-tls").value = "disable";
    document.getElementById("db-cfg-enabled").checked = true;
    document.getElementById("db-cfg-save").textContent = "新增数据源";
    var title = document.getElementById("db-cfg-modal-title");
    if (title) title.textContent = "新增数据源";
    setFormModalResult("db-cfg-modal-result", "", false);
    var res = document.getElementById("db-cfg-result");
    if (res) res.textContent = "";
  }

  function saveDbSource() {
    var payload = {
      name: document.getElementById("db-cfg-name").value.trim(),
      dialect: document.getElementById("db-cfg-dialect").value,
      host: document.getElementById("db-cfg-host").value.trim(),
      port: parseInt(document.getElementById("db-cfg-port").value, 10) || 0,
      database: document.getElementById("db-cfg-database").value.trim(),
      username: document.getElementById("db-cfg-username").value.trim(),
      password: document.getElementById("db-cfg-password").value,
      tlsMode: document.getElementById("db-cfg-tls").value,
      enabled: !!document.getElementById("db-cfg-enabled").checked
    };
    var url = "/console/api/db/sources";
    var method = "POST";
    if (dbEditId) {
      url += "/" + encodeURIComponent(dbEditId);
      method = "PUT";
    }
    setFormModalResult("db-cfg-modal-result", "保存中…", false);
    getJSON(url, {
      method: method,
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (view) {
      resetDbForm();
      closeFormModal("db-cfg-modal");
      setBody("db-cfg-result", el("div", { class: "chart-latest mono", text: "已保存：" + view.name + " (" + view.id + ")" }));
      loadDbSources();
    }).catch(function (err) {
      setFormModalResult("db-cfg-modal-result", "保存失败：" + err.message, true);
    });
  }

  function testDbSource(id) {
    setBody("db-cfg-result", el("div", { class: "chart-latest mono", text: "测试连接中…" }));
    getJSON("/console/api/db/sources/" + encodeURIComponent(id) + "/test", { method: "POST" }).then(function () {
      setBody("db-cfg-result", el("div", { class: "chart-latest mono", text: "连接成功：" + id }));
    }).catch(function (err) {
      setBody("db-cfg-result", errorBox("连接失败：" + err.message));
    });
  }

  function deleteDbSource(id) {
    if (!window.confirm("确认删除数据源 " + id + "？删除后不可恢复。")) return;
    getJSON("/console/api/db/sources/" + encodeURIComponent(id), { method: "DELETE" }).then(function () {
      if (dbEditId === id) resetDbForm();
      setBody("db-cfg-result", el("div", { class: "chart-latest mono", text: "已删除：" + id }));
      loadDbSources();
    }).catch(function (err) {
      setBody("db-cfg-result", errorBox("删除失败：" + err.message));
    });
  }

  function runDbQuery(explain) {
    var sourceId = document.getElementById("db-query-source").value;
    var sql = document.getElementById("db-query-sql").value;
    var runBtn = document.getElementById("db-query-run");
    var exBtn = document.getElementById("db-query-explain");
    if (!sourceId) {
      setBody("db-query-result", errorBox("请先配置并选择数据源"));
      return;
    }
    if (!sql.trim()) {
      setBody("db-query-result", errorBox("请输入 SQL"));
      return;
    }
    setBody("db-query-result", el("div", { class: "chart-latest mono", text: "查询中…" }));
    setBody("db-query-table", empty("等待结果…"));
    if (runBtn) runBtn.disabled = true;
    if (exBtn) exBtn.disabled = true;
    var url = explain ? "/console/api/db/explain" : "/console/api/db/query";
    getJSON(url, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ sourceId: sourceId, sql: sql })
    }).then(function (res) {
      var status = (res.kind || "query") + " · " + (res.sourceName || res.sourceId) + " · " +
        (res.rowCount == null ? 0 : res.rowCount) + " 行 · " + (res.durationMs == null ? "—" : res.durationMs + " ms");
      if (res.truncated) status += " · 结果已截断";
      setBody("db-query-result", el("div", { class: "container-status mono", text: status }));
      if (!res.columns || !res.columns.length) {
        setBody("db-query-table", empty("查询成功，无结果"));
        return;
      }
      var rows = (res.rows || []).map(function (row) {
        return el("tr", null, row.map(function (v) {
          var text = v == null ? "NULL" : (typeof v === "object" ? JSON.stringify(v) : String(v));
          return el("td", { text: text });
        }));
      });
      setBody("db-query-table", panel(table(res.columns, rows)));
    }).catch(function (err) {
      setBody("db-query-result", errorBox("查询失败：" + err.message));
      setBody("db-query-table", empty("无结果"));
    }).then(function () {
      if (runBtn) runBtn.disabled = false;
      if (exBtn) exBtn.disabled = false;
    });
  }

  // 脚本来自 crontab 解析。查询条件是"名称 + 主机（IP）"，两个都支持模糊。
  var scriptQuery = { name: "", host: "" };

  // 主机下拉：IP 来自机器表，自己画菜单而不是用 datalist——datalist 的样式
  // 跟系统走，各浏览器长得不一样，也没法跟页面配色统一。
  var scriptHosts = [];

  function loadScriptHosts() {
    getJSON("/console/api/machines").then(function (rows) {
      scriptHosts = [];
      (rows || []).forEach(function (m) {
        var ip = m.hostIp || m.id;
        if (ip && scriptHosts.indexOf(ip) < 0) scriptHosts.push(ip);
      });
    }).catch(function () {});
  }

  var machineComboState = {};

  function initMachineCombo(prefix) {
    if (machineComboState[prefix]) return;
    var base = prefix + "-machine";
    var input = document.getElementById(base + "-input");
    var hidden = document.getElementById(base);
    var menu = document.getElementById(base + "-menu");
    if (!input || !hidden || !menu) return;
    var state = machineComboState[prefix] = { input: input, hidden: hidden, menu: menu, items: [] };
    function filtered(all) {
      var q = input.value.trim().toLowerCase();
      return state.items.filter(function (m) {
        return all || !q || m.label.toLowerCase().indexOf(q) >= 0 || m.id.toLowerCase().indexOf(q) >= 0;
      });
    }
    function openMenu(all) {
      var items = filtered(all);
      menu.textContent = "";
      if (!items.length) {
        menu.appendChild(el("div", { class: "combo-empty", text: "没有匹配的主机" }));
      } else {
        items.forEach(function (m, i) {
          menu.appendChild(el("button", {
            type: "button", class: "combo-item" + (i === 0 ? " is-active" : ""), role: "option", text: m.label,
            onclick: function () { choose(m); }
          }));
        });
      }
      menu.hidden = false;
      input.setAttribute("aria-expanded", "true");
    }
    function closeMenu() {
      menu.hidden = true;
      input.setAttribute("aria-expanded", "false");
    }
    function choose(m) {
      var changed = hidden.value !== m.id;
      hidden.value = m.id;
      input.value = m.label;
      closeMenu();
      if (changed) hidden.dispatchEvent(new Event("change", { bubbles: true }));
    }
    input.addEventListener("focus", function () { openMenu(true); });
    input.addEventListener("input", function () {
      if (hidden.value) {
        hidden.value = "";
        hidden.dispatchEvent(new Event("change", { bubbles: true }));
      }
      openMenu(false);
    });
    input.addEventListener("keydown", function (ev) {
      var items = Array.prototype.slice.call(menu.querySelectorAll(".combo-item"));
      var idx = items.findIndex(function (b) { return b.classList.contains("is-active"); });
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        if (!items.length) return;
        var next = ev.key === "ArrowDown" ? (idx + 1) % items.length : (idx <= 0 ? items.length - 1 : idx - 1);
        items.forEach(function (b, i) { b.classList.toggle("is-active", i === next); });
        items[next].scrollIntoView({ block: "nearest" });
      } else if (ev.key === "Enter" && idx >= 0) {
        ev.preventDefault();
        items[idx].click();
      } else if (ev.key === "Escape") {
        closeMenu();
      }
    });
    document.addEventListener("click", function (ev) {
      var combo = input.closest(".combo");
      if (combo && !combo.contains(ev.target)) closeMenu();
    });
  }

  function setMachineOptions(prefix, rows, selectedId) {
    initMachineCombo(prefix);
    var st = machineComboState[prefix];
    if (!st) return;
    st.items = (rows || []).map(function (m) {
      return { id: m.id, label: m.hostIp ? m.hostIp + "（" + m.id + "）" : m.id };
    });
    var pick = st.items.filter(function (m) { return m.id === selectedId; })[0] || st.items[0] || null;
    st.hidden.value = pick ? pick.id : "";
    st.input.value = pick ? pick.label : "";
    st.menu.hidden = true;
    st.input.setAttribute("aria-expanded", "false");
  }

  // openHostMenu 按输入框里的内容过滤候选项，输入即筛。
  function openHostMenu() {
    var input = document.getElementById("scripts-q-host");
    var menu = document.getElementById("scripts-host-menu");
    if (!input || !menu) return;
    var q = input.value.trim().toLowerCase();
    var items = scriptHosts.filter(function (h) { return !q || h.toLowerCase().indexOf(q) >= 0; });
    menu.textContent = "";
    if (!items.length) {
      menu.appendChild(el("div", { class: "combo-empty", text: "没有匹配的主机" }));
    } else {
      items.forEach(function (h) {
        menu.appendChild(el("button", {
          type: "button", class: "combo-item", role: "option", text: h,
          onclick: function () {
            input.value = h;
            closeHostMenu();
            input.focus();
          }
        }));
      });
    }
    menu.hidden = false;
    input.setAttribute("aria-expanded", "true");
  }

  function closeHostMenu() {
    var menu = document.getElementById("scripts-host-menu");
    if (menu) menu.hidden = true;
    var input = document.getElementById("scripts-q-host");
    if (input) input.setAttribute("aria-expanded", "false");
  }

  function loadScripts() {
    var box = document.getElementById("scripts-body");
    box.textContent = "加载中…";
    var q = [];
    if (scriptQuery.name) q.push("name=" + encodeURIComponent(scriptQuery.name));
    if (scriptQuery.host) q.push("host=" + encodeURIComponent(scriptQuery.host));
    getJSON("/console/api/scripts" + (q.length ? "?" + q.join("&") : "")).then(function (rows) {
      if (!Array.isArray(rows) || rows.length === 0) {
        setBody("scripts-body", empty("没有匹配的脚本"));
        return;
      }
      setBody("scripts-body", panel(table(
        ["脚本名称", "机器", "描述", "脚本路径", "日志路径", "调度周期", "默认传参", "操作"],
        rows.map(scriptRow)
      )));
    }).catch(function (err) {
      setBody("scripts-body", errorBox(err.message));
    });
  }

  // dash 把空值统一显示成"无"。
  function dash(v) { return v == null || v === "" ? "无" : String(v); }

  function scriptRow(s) {
    var descCell = el("td", null, [el("span", { text: dash(s.description) })]);
    var actCell = el("td", { class: "script-actions" }, [
      el("button", {
        type: "button", class: "btn-quiet", text: "编辑",
        onclick: function () { editScriptDesc(s, descCell); }
      }),
      el("button", {
        type: "button", class: "btn-quiet", text: "运行",
        onclick: function () { openScriptRun(s); }
      })
    ]);
    return el("tr", null, [
      el("td", null, [el("span", { class: "mono", text: s.name })]),
      el("td", null, [el("span", { class: "mono", text: dash(s.hostIp || s.machineId) })]),
      descCell,
      el("td", null, [el("span", { class: "mono", text: dash(s.scriptPath) })]),
      el("td", null, [el("span", { class: "mono", text: dash(s.logPath) })]),
      el("td", null, [el("span", { class: "mono", text: dash(s.schedule) })]),
      el("td", null, [el("span", { class: "mono", text: dash(s.args) })]),
      actCell
    ]);
  }

  function editScriptDesc(s, cell) {
    var input = el("input", { type: "text", class: "inline-input" });
    input.value = s.description || "";
    var save = el("button", {
      type: "button", class: "btn-approve", text: "保存",
      onclick: function () {
        save.disabled = true;
        getJSON("/console/api/scripts/meta", {
          method: "PUT",
          headers: { "Accept": "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ machineId: s.machineId, scriptPath: s.scriptPath, description: input.value })
        }).then(function () { loadScripts(); }).catch(function (err) {
          save.disabled = false;
          cell.appendChild(errorBox(err.message));
        });
      }
    });
    var cancel = el("button", { type: "button", class: "btn-quiet", text: "取消", onclick: function () { loadScripts(); } });
    cell.textContent = "";
    cell.appendChild(input);
    cell.appendChild(save);
    cell.appendChild(cancel);
    input.focus();
  }

  // openScriptRun 在表格上方展开运行面板：传参可改，默认填 crontab 里的默认传参。
  function openScriptRun(s) {
    var host = document.getElementById("scripts-run");
    host.textContent = "";
    var argsInput = el("input", { type: "text", class: "inline-input" });
    argsInput.value = s.args || "";
    var result = el("div", { class: "run-result" });
    var submit = el("button", {
      type: "button", class: "btn-approve", text: "提交运行",
      onclick: function () {
        submit.disabled = true;
        result.textContent = "提交中…";
        getJSON("/console/api/scripts/run", {
          method: "POST",
          headers: { "Accept": "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ machineId: s.machineId, scriptPath: s.scriptPath, args: argsInput.value })
        }).then(function (res) {
          submit.disabled = false;
          result.textContent = "已启动（PID " + res.pid + "）：" + res.command + " >> " + res.logPath;
        }).catch(function (err) {
          submit.disabled = false;
          result.textContent = "运行失败：" + err.message;
        });
      }
    });
    var close = el("button", { type: "button", class: "btn-quiet", text: "关闭", onclick: function () { host.textContent = ""; } });
    host.appendChild(el("div", { class: "qperm-head", text: "运行脚本：" + s.name + "（" + dash(s.hostIp || s.machineId) + "）" }));
    host.appendChild(el("div", { class: "qperm-group" }, [
      el("label", { class: "qperm-item" }, [el("span", { text: "传参" }), argsInput])
    ]));
    host.appendChild(el("div", { class: "qperm-actions" }, [submit, close]));
    host.appendChild(result);
  }

  // ── 上传下载 ──────────────────────────────
  // 上传/下载/回退都走管理端接口，不暴露成 MCP 工具：这些都是改目标主机文件
  // 的操作。幂等判断在服务端做：目标主机上已有相同内容的文件时直接返回提示，
  // 一个字节都不往节点传；覆盖时节点按"一天一次"规则留 bak_文件名_yyyymmdd。
  // CP 不落库：主机上的副本文件本身就是记录来源，保留数量存在主机 agent.json。

  function fmtSize(n) {
    if (n == null) return "—";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
  }

  function fileResult(msg) {
    var box = document.getElementById("files-result");
    if (box) box.textContent = msg || "";
  }

  // fileTarget 取目标主机与目标路径；缺一个就抛错让调用方展示。
  function fileTarget() {
    var machine = document.getElementById("files-machine").value;
    var path = document.getElementById("files-path").value.trim();
    if (!machine) throw new Error("请先选目标主机");
    if (!path) throw new Error("请填目标路径（完整路径与文件名）");
    return { machine: machine, path: path };
  }

  function loadFiles() {
    var box = document.getElementById("files-backups");
    if (box && box.textContent.trim() === "加载中…") {
      box.textContent = "填写目标路径后点击“查历史副本”";
    }
    loadFileMachines();
    loadFileSettings();
  }

  function loadFileMachines() {
    var sel = document.getElementById("files-machine");
    if (!sel) return;
    var prev = sel.value;
    getJSON("/console/api/machines").then(function (rows) {
      setMachineOptions("files", rows, prev);
      loadFileSettings();
    }).catch(function (err) {
      fileResult("读主机列表失败：" + err.message);
    });
  }

  // 保留数量存在被管主机 agent.json 里，按当前选中的主机现读；控制台只读。
  function loadFileSettings() {
    var sel = document.getElementById("files-machine");
    var note = document.getElementById("files-keep-note");
    if (!sel || !sel.value) {
      if (note) note.textContent = "先选目标主机";
      return;
    }
    var machine = sel.value;
    getJSON("/console/api/files/settings?machineId=" + encodeURIComponent(machine)).then(function (s) {
      if (sel.value !== machine) return;
      note.textContent = "当前 " + s.keep + " 份";
    }).catch(function (err) {
      if (sel.value !== machine) return;
      note.textContent = "读设置失败：" + err.message;
    });
  }

  function uploadFile() {
    var target;
    try { target = fileTarget(); } catch (e) { fileResult(e.message); return; }
    var input = document.getElementById("files-input");
    if (!input.files || !input.files.length) { fileResult("请先选择要上传的文件"); return; }
    var file = input.files[0];
    var btn = document.getElementById("files-upload");
    btn.disabled = true;
    fileResult("上传中：" + file.name + "（" + fmtSize(file.size) + "）…");
    var q = "machineId=" + encodeURIComponent(target.machine) + "&path=" + encodeURIComponent(target.path);
    getJSON("/console/api/files/upload?" + q, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
      body: file
    }).then(function (res) {
      btn.disabled = false;
      if (res.skipped) {
        fileResult("未执行上传：" + res.message);
      } else {
        var msg = "上传成功：" + res.path + "（" + fmtSize(res.size) + "）";
        if (res.backup) msg += "；原文件已备份为 " + res.backup;
        else if (res.replaced) msg += "；当天副本已存在，直接覆盖";
        msg += "；现有历史副本 " + (res.backups || []).length + " 个";
        fileResult(msg);
        renderFileBackups(target, res.backups || []);
      }
    }).catch(function (err) {
      btn.disabled = false;
      fileResult("上传失败：" + err.message);
    });
  }

  function downloadFile() {
    var target;
    try { target = fileTarget(); } catch (e) { fileResult(e.message); return; }
    var q = "machineId=" + encodeURIComponent(target.machine) + "&path=" + encodeURIComponent(target.path);
    fileResult("下载中…");
    fetch("/console/api/files/download?" + q, { credentials: "same-origin" }).then(function (res) {
      if (!res.ok) {
        return res.json().catch(function () { return null; }).then(function (body) {
          throw new Error(body && body.error ? body.error : ("请求失败 (" + res.status + ")"));
        });
      }
      return res.blob().then(function (blob) {
        var name = target.path.split("/").pop() || "download";
        var url = URL.createObjectURL(blob);
        var a = el("a", { href: url, download: name });
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        fileResult("已下载：" + name + "（" + fmtSize(blob.size) + "）");
      });
    }).catch(function (err) {
      fileResult("下载失败：" + err.message);
    });
  }

  function loadFileBackups() {
    var target;
    try { target = fileTarget(); } catch (e) { fileResult(e.message); return; }
    var q = "machineId=" + encodeURIComponent(target.machine) + "&path=" + encodeURIComponent(target.path);
    document.getElementById("files-backup-note").textContent = "查询中…";
    getJSON("/console/api/files/backups?" + q).then(function (res) {
      renderFileBackups(target, res.backups || []);
    }).catch(function (err) {
      document.getElementById("files-backup-note").textContent = "";
      setBody("files-backups", errorBox(err.message));
    });
  }

  function renderFileBackups(target, backups) {
    document.getElementById("files-backup-note").textContent = target.path + " · " + backups.length + " 个副本";
    if (!backups.length) {
      setBody("files-backups", empty("这个文件还没有历史副本"));
      return;
    }
    var trs = backups.map(function (b) {
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: target.machine })]),
        el("td", null, [el("span", { class: "mono", text: target.path })]),
        el("td", null, [el("span", { class: "mono", text: b.name })]),
        el("td", { text: fmtSize(b.size) }),
        el("td", { text: fmtTime(b.modTime) }),
        el("td", { class: "script-actions" }, [
          el("button", {
            type: "button", class: "btn-quiet", text: "回退到此版本",
            onclick: function () { restoreFile(target, b.name); }
          })
        ])
      ]);
    });
    setBody("files-backups", panel(table(["主机", "路径", "副本名", "大小", "修改时间", "操作"], trs)));
  }

  function restoreFile(target, backup) {
    if (!window.confirm("用副本 " + backup + " 覆盖 " + target.path + " ？当前文件会按当天规则先留一份副本。")) return;
    fileResult("回退中…");
    getJSON("/console/api/files/restore", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: target.machine, path: target.path, backup: backup })
    }).then(function (res) {
      var msg = "已回退到 " + res.backup + "（" + fmtSize(res.size) + "）";
      if (res.backupCreated) msg += "；回退前的文件已备份为 " + res.backupCreated;
      fileResult(msg);
      renderFileBackups(target, res.backups || []);
    }).catch(function (err) {
      fileResult("回退失败：" + err.message);
    });
  }

  function hasPerm(p) {
    return !!(me && (me.isAdmin || (me.perms || []).indexOf(p) >= 0));
  }

  function updateTokenPermSummary() {
    var box = document.getElementById("token-perms");
    var sum = document.getElementById("token-perms-summary");
    if (!box || !sum) return;
    var all = box.querySelectorAll("input[data-perm]");
    var checked = box.querySelectorAll("input[data-perm]:checked");
    var menus = 0;
    Array.prototype.forEach.call(box.querySelectorAll(".perm-row"), function (row) {
      if (row.querySelector("input[data-perm]:checked")) menus++;
    });
    if (checked.length === 0) {
      sum.textContent = "未选择任何权限（0 / " + all.length + "）";
    } else if (checked.length === all.length) {
      sum.textContent = "已全选（" + all.length + " / " + all.length + "）";
    } else {
      sum.textContent = "已选 " + checked.length + " / " + all.length + " 项 · " + menus + " 个菜单";
    }
  }

  function renderPermGrid(containerId, checked, allowed) {
    var box = document.getElementById(containerId);
    if (!box) return;
    box.textContent = "";
    MENUS.forEach(function (m) {
      var row = el("div", { class: "perm-row" });
      row.appendChild(el("span", { class: "perm-label", text: m.label }));
      ["query", "edit"].forEach(function (action) {
        var perm = m.key + "." + action;
        var labelText = action === "query" ? "查询" : "编辑";
        var cb = el("input", { type: "checkbox" });
        cb.setAttribute("data-perm", perm);
        if ((checked || []).indexOf(perm) >= 0) cb.checked = true;
        if (allowed && allowed.indexOf(perm) < 0) cb.disabled = true;
        var lab = el("label", null, [cb, el("span", { text: labelText })]);
        row.appendChild(lab);
      });
      box.appendChild(row);
    });
    if (containerId === "token-perms") {
      box.onchange = updateTokenPermSummary;
      updateTokenPermSummary();
    }
  }

  function collectPerms(containerId) {
    var box = document.getElementById(containerId);
    if (!box) return [];
    return Array.prototype.slice.call(box.querySelectorAll("input[data-perm]:checked")).map(function (cb) {
      return cb.getAttribute("data-perm");
    });
  }

  function loadMe() {
    return getJSON("/console/api/auth/me").then(function (info) {
      me = info || me;
      if (me.diskUsage !== false) me.diskUsage = true;
      if (me.procScan !== false) me.procScan = true;
      if (!(Number(me.sessionIdleSeconds) > 0)) me.sessionIdleSeconds = 14400;
      startIdleWatch();
      var who = document.getElementById("whoami");
      if (who) who.textContent = "当前账号：" + (me.userId || "") + (me.isAdmin ? "（管理员）" : "");
      var settingsMenu = document.getElementById("settings-menu");
      if (settingsMenu) settingsMenu.hidden = false;
      applyNav();
      if (current === "deploy" && !me.isAdmin) {
        show("approvals");
        return me;
      }
      if (me.mustChangePassword) {
        show("profile");
        var r = document.getElementById("pw-result");
        if (r) r.textContent = "首次登录必须先修改密码";
      }
      if (!me.mustChangePassword && loaders[current]) loaders[current]();
      return me;
    }).catch(function () {
      redirectToLogin();
    });
  }

  function applyNav() {
    var map = { approvals: "approvals", machines: "machines", events: "events", scripts: "scripts", processes: "processes", fe: "fe", be: "be", container: "container", db: "db", files: "files", tokens: "tokens" };
    document.querySelectorAll(".nav-item").forEach(function (a) {
      var v = a.getAttribute("data-view");
      var visible = true;
      if (v === "accounts" || v === "roles" || v === "deploy") visible = !!me.isAdmin;
      else if (map[v]) visible = me.isAdmin || hasPerm(map[v] + ".query");
      if (me.mustChangePassword) visible = false;
      a.hidden = !visible;
    });
    document.querySelectorAll(".nav-group").forEach(function (g) {
      var visible = Array.prototype.some.call(g.querySelectorAll(".nav-item"), function (a) { return !a.hidden; });
      g.hidden = !visible;
    });
  }

  function permSummary(perms) {
    var labels = {};
    MENUS.forEach(function (m) { labels[m.key] = m.label; });
    labels.accounts = "账号管理";
    labels.roles = "角色管理";
    var out = [];
    var known = {};
    Object.keys(labels).forEach(function (key) {
      known[key + ".query"] = true;
      known[key + ".edit"] = true;
      var q = perms.indexOf(key + ".query") !== -1;
      var e = perms.indexOf(key + ".edit") !== -1;
      if (q || e) {
        var acts = [];
        if (q) acts.push("查询");
        if (e) acts.push("编辑");
        out.push(labels[key] + "：" + acts.join("/"));
      }
    });
    perms.forEach(function (p) { if (!known[p]) out.push(p); });
    return out.join("；");
  }

  function loadProfile() {
    var box = document.getElementById("profile-info");
    if (!box) return;
    box.textContent = "加载中…";
    getJSON("/console/api/auth/me").then(function (info) {
      me = info || me;
      var roles = (me.roles || []).join("、") || (me.isAdmin ? "内置管理员" : "—");
      var rows = [
        el("tr", null, [el("th", { scope: "row", text: "账号 ID" }), el("td", null, [el("span", { class: "mono", text: me.userId || "—" })])]),
        el("tr", null, [el("th", { scope: "row", text: "姓名" }), el("td", { text: me.name || "—" })]),
        el("tr", null, [el("th", { scope: "row", text: "角色" }), el("td", { text: roles })]),
        el("tr", null, [el("th", { scope: "row", text: "权限" }), el("td", { text: permSummary(me.perms || []) || "—" })]),
        el("tr", null, [el("th", { scope: "row", text: "状态" }), el("td", { text: me.disabled ? "已禁用" : "启用" })]),
        el("tr", null, [el("th", { scope: "row", text: "创建时间" }), el("td", { text: fmtTime(me.createdAt) })]),
        el("tr", null, [el("th", { scope: "row", text: "最近登录" }), el("td", { text: fmtTime(me.lastLoginAt) })]),
        el("tr", null, [el("th", { scope: "row", text: "首次登录改密" }), el("td", { text: me.mustChangePassword ? "是" : "否" })])
      ];
      setBody("profile-info", panel(table(["项目", "值"], rows)));
      if (!me.mustChangePassword) {
        var r = document.getElementById("pw-result");
        if (r) r.textContent = "";
      }
    }).catch(function (err) {
      setBody("profile-info", errorBox(err.message));
    });
  }

  var editingToken = null;

  function loadTokens() {
    var box = document.getElementById("tokens-body");
    box.textContent = "加载中…";
    getJSON("/console/api/tokens").then(function (rows) {
      var list = Array.isArray(rows) ? rows : [];
      if (!me.isAdmin) {
        list = list.filter(function (t) { return t.userId === me.userId; });
      }
      var now = Date.now();
      if (list.length === 0) {
        setBody("tokens-body", empty(me.isAdmin ? "暂无 token" : "当前账号没有 token，点击“新建 / 重新生成 Token”创建"));
        return;
      }
      var headers = ["名称", "前缀", "创建时间", "过期时间", "状态", "权限", "编辑"];
      if (me.isAdmin) headers.unshift("所属账号");
      var trs = list.map(function (t) {
        var active = !t.revoked && (!t.expiresAt || new Date(t.expiresAt).getTime() > now);
        var status;
        if (t.revoked) {
          status = badge("revoked");
        } else if (!active) {
          status = badge("expired");
        } else if (t.legacy) {
          status = badge("legacy");
        } else {
          status = badge("active");
        }
        var cells = [];
        if (me.isAdmin) {
          cells.push(el("td", { text: t.userName ? t.userName + "（" + t.userId + "）" : t.userId }));
        }
        cells.push(el("td", { text: t.name }));
        cells.push(el("td", null, [el("span", { class: "mono", text: t.prefix })]));
        cells.push(el("td", { text: fmtTime(t.createdAt) }));
        cells.push(el("td", { text: fmtTime(t.expiresAt) }));
        cells.push(el("td", null, [status]));
        cells.push(el("td", { text: permSummary(t.perms || []) || "—" }));
        var editCell;
        if (t.userId === me.userId && active) {
          editCell = el("td", null, [el("div", { class: "actions" }, [
            el("button", { type: "button", class: "btn-quiet", text: "修改权限", onclick: function () { openTokenEditModal(t); } }),
            el("button", { type: "button", class: "btn-reject", text: "吊销", onclick: function () { revokeToken(t); } })
          ])]);
        } else {
          editCell = el("td", null, [el("span", { class: "path", text: "—" })]);
        }
        cells.push(editCell);
        return el("tr", null, cells);
      });
      setBody("tokens-body", panel(table(headers, trs)));
    }).catch(function (err) {
      setBody("tokens-body", errorBox(err.message));
    });
  }

  function openTokenEditModal(t) {
    editingToken = t;
    var info = document.getElementById("token-edit-info");
    if (info) info.textContent = "名称：" + (t.name || "—") + " · 前缀：" + (t.prefix || "—");
    setFormModalResult("token-edit-result", "", false);
    renderPermGrid("token-perms", t.perms || [], me.perms);
    var fold = document.getElementById("token-perms-fold");
    if (fold) fold.open = false;
    openFormModal("token-edit-modal");
  }

  function closeTokenEditModal() {
    editingToken = null;
    closeFormModal("token-edit-modal");
  }

  function createToken() {
    if (!confirm("新建 token 后，当前账号旧 token 会立即失效，确定继续？")) return;
    var box = document.getElementById("token-result");
    getJSON("/console/api/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "mcp" })
    }).then(function (res) {
      box.textContent = "新 token（只显示一次，请立即保存）：" + res.plaintext + "；过期时间：" + fmtTime(res.expiresAt);
      loadTokens();
    }).catch(function (err) {
      box.textContent = "创建失败：" + err.message;
    });
  }

  function saveTokenPerms() {
    if (!editingToken) return;
    setFormModalResult("token-edit-result", "保存中…", false);
    getJSON("/console/api/tokens/" + encodeURIComponent(editingToken.tokenId), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ perms: collectPerms("token-perms") })
    }).then(function () {
      closeTokenEditModal();
      var box = document.getElementById("token-result");
      if (box) box.textContent = "token 权限已保存";
      loadTokens();
    }).catch(function (err) {
      setFormModalResult("token-edit-result", "保存失败：" + err.message, true);
    });
  }

  function revokeToken(t) {
    if (!t || !confirm("确定吊销 token " + (t.name || t.prefix || t.tokenId) + "？吊销后 MCP 将无法使用它。")) return;
    getJSON("/console/api/tokens/" + encodeURIComponent(t.tokenId), { method: "DELETE" }).then(function () {
      if (editingToken && editingToken.tokenId === t.tokenId) closeTokenEditModal();
      var box = document.getElementById("token-result");
      if (box) box.textContent = "token 已吊销";
      loadTokens();
    }).catch(function (err) {
      var box = document.getElementById("token-result");
      if (box) box.textContent = "吊销失败：" + err.message;
    });
  }

  function randomPassword() {
    var charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
    var buf = new Uint32Array(16);
    function pick() {
      crypto.getRandomValues(buf);
      var out = "";
      for (var i = 0; i < buf.length; i++) out += charset.charAt(buf[i] % charset.length);
      return out;
    }
    var userId = (me.userId || "").toLowerCase();
    for (var n = 0; n < 50; n++) {
      var pw = pick();
      if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[0-9]/.test(pw) && /[!@#$%^&*]/.test(pw) &&
          (!userId || pw.toLowerCase().indexOf(userId) === -1)) {
        return pw;
      }
    }
    return pick();
  }

  function generatePassword() {
    var pw = randomPassword();
    document.getElementById("pw-new").value = pw;
    document.getElementById("pw-confirm").value = pw;
    var box = document.getElementById("pw-result");
    if (box) box.textContent = "已生成随机密码：" + pw + "（请先保存，再点击“修改密码”）";
  }

  function changeMyPassword() {
    var oldPw = document.getElementById("pw-old").value;
    var newPw = document.getElementById("pw-new").value;
    var confirmPw = document.getElementById("pw-confirm").value;
    var box = document.getElementById("pw-result");
    if (newPw !== confirmPw) { box.textContent = "两次输入的新密码不一致"; return; }
    getJSON("/console/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ oldPassword: oldPw, newPassword: newPw })
    }).then(function () {
      box.textContent = "密码已修改，请重新登录";
      setTimeout(function () { location.href = "/console"; }, 800);
    }).catch(function (err) {
      box.textContent = "修改失败：" + err.message;
    });
  }

  var rolesCache = [];
  var accountsCache = [];
  var accountEditId = null;
  var roleEditId = null;

  function loadRoles() {
    var box = document.getElementById("roles-body");
    box.textContent = "加载中…";
    getJSON("/console/api/roles").then(function (rows) {
      rolesCache = Array.isArray(rows) ? rows : [];
      renderRoles();
      var cur = roleEditId ? rolesCache.filter(function (r) { return r.id === roleEditId; })[0] : null;
      renderPermGrid("role-perms", cur ? (cur.perms || []) : [], null);
    }).catch(function (err) {
      setBody("roles-body", errorBox(err.message));
    });
  }

  function renderRoles() {
    if (!rolesCache.length) { setBody("roles-body", empty("暂无角色")); return; }
    var trs = rolesCache.map(function (r) {
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: r.id })]),
        el("td", { text: r.name }),
        el("td", { text: r.description || "—" }),
        el("td", { text: (r.perms || []).join(", ") || "—" }),
        el("td", { text: String(r.userCount || 0) }),
        el("td", null, [r.enabled ? badge("active") : badge("disabled")]),
        el("td", null, [
          el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () { editRole(r.id); } }),
          el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () { deleteRole(r.id); } })
        ])
      ]);
    });
    setBody("roles-body", panel(table(["ID", "名称", "描述", "权限", "账号数", "状态", "操作"], trs)));
  }

  function resetRoleForm() {
    roleEditId = null;
    document.getElementById("role-name").value = "";
    document.getElementById("role-desc").value = "";
    document.getElementById("role-enabled").checked = true;
    document.getElementById("role-form-title").textContent = "新增角色";
    setFormModalResult("role-modal-result", "", false);
    document.getElementById("role-result").textContent = "";
    renderPermGrid("role-perms", [], null);
  }

  function editRole(id) {
    var r = rolesCache.filter(function (x) { return x.id === id; })[0];
    if (!r) return;
    roleEditId = id;
    document.getElementById("role-name").value = r.name;
    document.getElementById("role-desc").value = r.description || "";
    document.getElementById("role-enabled").checked = !!r.enabled;
    document.getElementById("role-form-title").textContent = "编辑角色 " + id;
    setFormModalResult("role-modal-result", "", false);
    openFormModal("role-form-modal");
    renderPermGrid("role-perms", r.perms || [], null);
  }

  function saveRole() {
    var box = document.getElementById("role-result");
    var payload = {
      name: document.getElementById("role-name").value.trim(),
      description: document.getElementById("role-desc").value.trim(),
      enabled: document.getElementById("role-enabled").checked,
      perms: collectPerms("role-perms")
    };
    var url = "/console/api/roles" + (roleEditId ? "/" + encodeURIComponent(roleEditId) : "");
    getJSON(url, {
      method: roleEditId ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function () {
      resetRoleForm();
      closeFormModal("role-form-modal");
      box.textContent = "角色已保存";
      loadRoles();
    }).catch(function (err) {
      setFormModalResult("role-modal-result", "保存失败：" + err.message, true);
    });
  }

  function deleteRole(id) {
    if (!confirm("确定删除角色 " + id + "？")) return;
    getJSON("/console/api/roles/" + encodeURIComponent(id), { method: "DELETE" }).then(function () {
      resetRoleForm();
      loadRoles();
    }).catch(function (err) {
      document.getElementById("role-result").textContent = "删除失败：" + err.message;
    });
  }

  function loadAccounts() {
    var box = document.getElementById("accounts-body");
    box.textContent = "加载中…";
    Promise.all([getJSON("/console/api/accounts"), getJSON("/console/api/roles")]).then(function (vals) {
      accountsCache = Array.isArray(vals[0]) ? vals[0] : [];
      rolesCache = Array.isArray(vals[1]) ? vals[1] : [];
      renderAccounts();
      if (!accountEditId) renderAccountRoleOptions([]);
    }).catch(function (err) {
      setBody("accounts-body", errorBox(err.message));
    });
  }

  var selectedAccountRoleIDs = [];

  function renderAccountRoleOptions(selected) {
    selectedAccountRoleIDs = (selected || []).slice();
    var text = document.getElementById("account-roles-display");
    if (!text) return;
    var names = rolesCache.filter(function (r) { return selectedAccountRoleIDs.indexOf(r.id) !== -1; })
      .map(function (r) { return r.name + (r.enabled ? "" : "（已禁用）"); });
    text.textContent = names.length ? names.join("、") : "未选择角色";
  }

  function collectAccountRoleIDs() {
    return selectedAccountRoleIDs.slice();
  }

  function openRoleModal() {
    var list = document.getElementById("role-modal-list");
    list.textContent = "";
    rolesCache.forEach(function (r) {
      var cb = el("input", { type: "checkbox" });
      cb.value = r.id;
      cb.checked = selectedAccountRoleIDs.indexOf(r.id) !== -1;
      list.appendChild(el("label", null, [cb, document.createTextNode(r.name + (r.enabled ? "" : "（已禁用）"))]));
    });
    document.getElementById("role-modal").hidden = false;
  }

  function closeRoleModal() {
    document.getElementById("role-modal").hidden = true;
  }

  function confirmRoleModal() {
    selectedAccountRoleIDs = Array.prototype.slice.call(document.querySelectorAll("#role-modal-list input:checked")).map(function (x) { return x.value; });
    var text = document.getElementById("account-roles-display");
    if (text) {
      var names = rolesCache.filter(function (r) { return selectedAccountRoleIDs.indexOf(r.id) !== -1; })
        .map(function (r) { return r.name + (r.enabled ? "" : "（已禁用）"); });
      text.textContent = names.length ? names.join("、") : "未选择角色";
    }
    closeRoleModal();
  }

  function renderAccounts() {
    if (!accountsCache.length) { setBody("accounts-body", empty("暂无账号")); return; }
    var trs = accountsCache.map(function (a) {
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: a.userId })]),
        el("td", { text: a.name }),
        el("td", { text: a.isAdmin ? "内置管理员" : ((a.roles || []).map(function (r) { return r.name + (r.enabled ? "" : "（已禁用）"); }).join("、") || "—") }),
        el("td", { text: (a.effectivePerms || []).join(", ") || "—" }),
        el("td", null, [a.disabled ? badge("disabled") : badge("active")]),
        el("td", null, [
          a.isAdmin ? el("span", { text: "—" }) : el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () { editAccount(a.userId); } }),
          a.isAdmin ? null : el("button", { type: "button", class: "btn-quiet", text: a.disabled ? "启用" : "禁用", onclick: function () { toggleAccount(a); } }),
          a.isAdmin ? null : el("button", { type: "button", class: "btn-quiet", text: "初始化密码", onclick: function () { resetAccountPassword(a.userId); } }),
          a.isAdmin ? null : el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () { deleteAccount(a.userId); } })
        ])
      ]);
    });
    setBody("accounts-body", panel(table(["账号", "姓名", "角色", "有效权限", "状态", "操作"], trs)));
  }

  function resetAccountForm() {
    accountEditId = null;
    document.getElementById("account-id").value = "";
    document.getElementById("account-id").disabled = false;
    document.getElementById("account-name").value = "";
    document.getElementById("account-password").value = "";
    document.getElementById("account-password").placeholder = "初始密码（留空自动生成）";
    document.getElementById("account-must-change").checked = true;
    document.getElementById("account-form-title").textContent = "新增账号";
    setFormModalResult("account-modal-result", "", false);
    document.getElementById("account-result").textContent = "";
    renderAccountRoleOptions([]);
  }

  function editAccount(id) {
    var a = accountsCache.filter(function (x) { return x.userId === id; })[0];
    if (!a) return;
    accountEditId = id;
    document.getElementById("account-id").value = a.userId;
    document.getElementById("account-id").disabled = true;
    document.getElementById("account-name").value = a.name;
    document.getElementById("account-password").value = "";
    document.getElementById("account-password").placeholder = "留空不修改密码";
    document.getElementById("account-must-change").checked = !!a.mustChangePassword;
    document.getElementById("account-form-title").textContent = "编辑账号 " + id;
    setFormModalResult("account-modal-result", "", false);
    openFormModal("account-modal");
    var selected = a.roleIds && a.roleIds.length ? a.roleIds : (a.roleId ? [a.roleId] : []);
    renderAccountRoleOptions(selected);
  }

  function saveAccount() {
    var box = document.getElementById("account-result");
    var roleIds = collectAccountRoleIDs();
    if (roleIds.length === 0) { setFormModalResult("account-modal-result", "请至少勾选一个角色", true); return; }
    var payload = {
      userId: document.getElementById("account-id").value.trim(),
      name: document.getElementById("account-name").value.trim(),
      roleIds: roleIds,
      mustChangePassword: document.getElementById("account-must-change").checked
    };
    var pw = document.getElementById("account-password").value;
    if (pw) payload.password = pw;
    var url = "/console/api/accounts" + (accountEditId ? "/" + encodeURIComponent(accountEditId) : "");
    getJSON(url, {
      method: accountEditId ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (res) {
      var msg = res && res.tempPassword
        ? ("账号已保存，临时密码（只显示一次）：" + res.tempPassword + "，首次登录需修改")
        : "账号已保存";
      resetAccountForm();
      closeFormModal("account-modal");
      box.textContent = msg;
      loadAccounts();
    }).catch(function (err) {
      setFormModalResult("account-modal-result", "保存失败：" + err.message, true);
    });
  }

  function toggleAccount(a) {
    getJSON("/console/api/accounts/" + encodeURIComponent(a.userId), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: a.name, roleIds: (a.roleIds && a.roleIds.length ? a.roleIds : (a.roleId ? [a.roleId] : [])), disabled: !a.disabled })
    }).then(loadAccounts).catch(function (err) {
      document.getElementById("account-result").textContent = "操作失败：" + err.message;
    });
  }

  function resetAccountPassword(id) {
    if (!confirm("确定初始化账号 " + id + " 的密码？旧密码与会话会立即失效。")) return;
    getJSON("/console/api/accounts/" + encodeURIComponent(id) + "/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    }).then(function (res) {
      document.getElementById("account-result").textContent =
        "临时密码（只显示一次）：" + (res.tempPassword || "（已设置）") + "，首次登录需修改";
    }).catch(function (err) {
      document.getElementById("account-result").textContent = "初始化失败：" + err.message;
    });
  }

  function deleteAccount(id) {
    if (!confirm("确定删除账号 " + id + "？其会话和 token 会一并失效。")) return;
    getJSON("/console/api/accounts/" + encodeURIComponent(id), { method: "DELETE" }).then(loadAccounts).catch(function (err) {
      document.getElementById("account-result").textContent = "删除失败：" + err.message;
    });
  }

  // ── 前端上线 ──────────────────────────────
  // 目标配置清单与保留数量都存在被管主机 agent.json（feConfigs / feBackupKeep）；
  // 上线成功后自动把目标加入配置清单。zip 在 CP 先校验结构，再分片下发到节点，
  // 节点侧完成 tar.gz 备份、mv 切换与解压重命名。

  var feEditingId = null;
  var feTab = "main";
  var feBatchItems = [];
  var feBatchSelected = {};
  var feBatchLastErrors = [];
  var feBatchRunning = false;
  var feBatchReqSeq = 0;

  function feBatchKey(it) {
    return String(it.machineId || "") + "\u0000" + String(it.id || "");
  }

  function feBatchWarn(msg) {
    var box = document.getElementById("fe-batch-warn");
    if (box) box.textContent = msg || "";
  }

  function feBatchResult(msg) {
    var box = document.getElementById("fe-batch-result");
    if (box) box.textContent = msg || "";
  }

  function feBatchErrorsBox(msg) {
    var box = document.getElementById("fe-batch-errors");
    if (box) box.textContent = msg || "";
  }

  function applyFeTab() {
    Array.prototype.forEach.call(
      document.querySelectorAll("#fe-tabs button[data-fe-tab]"),
      function (b) {
        var active = b.getAttribute("data-fe-tab") === feTab;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
    );
    var main = document.getElementById("fe-main");
    var batch = document.getElementById("fe-batch");
    if (main) main.hidden = feTab !== "main";
    if (batch) batch.hidden = feTab !== "batch";
  }

  function loadFe() {
    var sel = document.getElementById("fe-machine");
    if (!sel) return;
    applyFeTab();
    var prev = sel.value;
    getJSON("/console/api/machines").then(function (rows) {
      setMachineOptions("fe", rows, prev);
      if (feTab === "batch") {
        loadFeBatch(false);
      } else {
        loadFeForMachine();
      }
    }).catch(function (err) {
      if (feTab === "batch") {
        feBatchResult("读主机列表失败：" + err.message);
      } else {
        feResult("读主机列表失败：" + err.message);
      }
    });
  }

  function switchFeTab(tab) {
    if (tab !== "batch") tab = "main";
    if (feTab === tab) return;
    feTab = tab;
    applyFeTab();
    if (feTab === "batch") {
      loadFeBatch(false);
    } else {
      loadFeForMachine();
    }
  }

  function refreshFeTab() {
    if (feTab === "batch") {
      loadFeBatch(false);
    } else {
      loadFe();
    }
  }

  function feMachine() {
    var sel = document.getElementById("fe-machine");
    return sel ? sel.value : "";
  }

  function feResult(msg) {
    var box = document.getElementById("fe-result");
    if (box) box.textContent = msg || "";
  }

  function loadFe() {
    var sel = document.getElementById("fe-machine");
    if (!sel) return;
    var prev = sel.value;
    getJSON("/console/api/machines").then(function (rows) {
      setMachineOptions("fe", rows, prev);
      loadFeForMachine();
    }).catch(function (err) {
      feResult("读主机列表失败：" + err.message);
    });
  }

  function resetFeConfigForm() {
    feEditingId = null;
    document.getElementById("fe-cfg-mark").value = "";
    document.getElementById("fe-cfg-path").value = "";
    document.getElementById("fe-cfg-dir").value = "";
    document.getElementById("fe-cfg-note").value = "";
    document.getElementById("fe-cfg-save").textContent = "新增配置";
    var title = document.getElementById("fe-cfg-modal-title");
    if (title) title.textContent = "新增配置";
    setFormModalResult("fe-cfg-modal-result", "", false);
  }

  function loadFeForMachine() {
    resetFeConfigForm();
    document.getElementById("fe-mark").value = "";
    document.getElementById("fe-path").value = "";
    document.getElementById("fe-dir").value = "";
    feResult("");
    if (!feMachine()) {
      document.getElementById("fe-config-body").textContent = "先选目标主机";
      document.getElementById("fe-current").textContent = "先选目标主机";
      document.getElementById("fe-backups").textContent = "先选目标主机";
      document.getElementById("fe-records").textContent = "先选目标主机";
      document.getElementById("fe-keep-note").textContent = "先选目标主机";
      return;
    }
    loadFeConfigs();
    loadFeSettings();
    loadFeState();
  }

  function loadFeConfigs() {
    var box = document.getElementById("fe-config-body");
    var note = document.getElementById("fe-config-note");
    var machine = feMachine();
    if (!box) return;
    if (!machine) { box.textContent = "先选目标主机"; if (note) note.textContent = ""; return; }
    box.textContent = "加载中…";
    getJSON("/console/api/fe/config?machineId=" + encodeURIComponent(machine)).then(function (data) {
      if (feMachine() !== machine) return;
      var items = (data && data.items) || [];
      if (note) note.textContent = "共 " + items.length + " 条（保存在目标主机 agent.json）";
      if (!items.length) {
        box.textContent = "";
        box.appendChild(empty("暂无配置，上传成功后会自动加入"));
        return;
      }
      var trs = items.map(function (it) {
        var use = el("button", { type: "button", class: "btn-quiet", text: "使用", onclick: function () {
          document.getElementById("fe-mark").value = it.mark || "";
          document.getElementById("fe-path").value = it.path;
          document.getElementById("fe-dir").value = it.dir;
          feResult("已选择目标：" + it.path + "/" + it.dir);
          loadFeState();
        } });
        var edit = el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () {
          feEditingId = it.id;
          document.getElementById("fe-cfg-mark").value = it.mark || "";
          document.getElementById("fe-cfg-path").value = it.path;
          document.getElementById("fe-cfg-dir").value = it.dir;
          document.getElementById("fe-cfg-note").value = it.note || "";
          document.getElementById("fe-cfg-save").textContent = "保存修改";
          document.getElementById("fe-cfg-modal-title").textContent = "编辑配置";
          setFormModalResult("fe-cfg-modal-result", "", false);
          openFormModal("fe-cfg-modal");
        } });
        var del = el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () {
          if (!window.confirm("删除配置 " + it.path + "/" + it.dir + "？")) return;
          getJSON("/console/api/fe/config?machineId=" + encodeURIComponent(machine) + "&id=" + encodeURIComponent(it.id), { method: "DELETE" }).then(function () {
            feResult("已删除配置：" + it.path + "/" + it.dir);
            loadFeConfigs();
          }).catch(function (err) {
            feResult("删除配置失败：" + err.message);
          });
        } });
        return el("tr", null, [
          el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
          el("td", null, [el("span", { class: "mono", text: it.path })]),
          el("td", null, [el("span", { class: "mono", text: it.dir })]),
          el("td", { text: it.note || "—" }),
          el("td", { text: fmtTime(it.updatedAt) }),
          el("td", null, [el("div", { class: "actions" }, [use, edit, del])])
        ]);
      });
      box.textContent = "";
      box.appendChild(table(["标识", "目标父目录", "前端包目录", "备注", "更新时间", "操作"], trs));
    }).catch(function (err) {
      box.textContent = "";
      box.appendChild(errorBox(err.message));
    });
  }

  function saveFeConfig() {
    var machine = feMachine();
    if (!machine) { setFormModalResult("fe-cfg-modal-result", "请先选目标主机", true); return; }
    var mark = document.getElementById("fe-cfg-mark").value.trim();
    var path = document.getElementById("fe-cfg-path").value.trim();
    var dir = document.getElementById("fe-cfg-dir").value.trim();
    var note = document.getElementById("fe-cfg-note").value.trim();
    if (!mark) { setFormModalResult("fe-cfg-modal-result", "请填写标识", true); return; }
    if (!path || !dir) { setFormModalResult("fe-cfg-modal-result", "请填目标父目录与前端包目录名", true); return; }
    var editing = !!feEditingId;
    var body = { machineId: machine, mark: mark, path: path, dir: dir, note: note };
    if (editing) body.id = feEditingId;
    getJSON("/console/api/fe/config", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var it = res && res.item;
      resetFeConfigForm();
      closeFormModal("fe-cfg-modal");
      feResult((editing ? "已保存配置：" : "已新增配置：") + (it ? it.path + "/" + it.dir : path + "/" + dir));
      if (it) {
        document.getElementById("fe-mark").value = it.mark || "";
        document.getElementById("fe-path").value = it.path;
        document.getElementById("fe-dir").value = it.dir;
      }
      loadFeConfigs();
      loadFeState();
    }).catch(function (err) {
      setFormModalResult("fe-cfg-modal-result", "保存配置失败：" + err.message, true);
    });
  }

  function loadFeSettings() {
    var machine = feMachine();
    var note = document.getElementById("fe-keep-note");
    var input = document.getElementById("fe-keep");
    if (!note || !input) return;
    if (!machine) { note.textContent = "先选目标主机"; return; }
    getJSON("/console/api/fe/settings?machineId=" + encodeURIComponent(machine)).then(function (s) {
      if (feMachine() !== machine) return;
      input.value = s.keep;
      note.textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
    }).catch(function (err) {
      if (feMachine() !== machine) return;
      note.textContent = "读设置失败：" + err.message;
    });
  }

  function saveFeKeep() {
    var machine = feMachine();
    if (!machine) { feResult("请先选目标主机"); return; }
    var keep = parseInt(document.getElementById("fe-keep").value, 10);
    if (isNaN(keep) || keep < 1 || keep > 50) { feResult("保留数量必须在 1~50 之间"); return; }
    getJSON("/console/api/fe/settings", {
      method: "PUT",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: machine, keep: keep })
    }).then(function (s) {
      document.getElementById("fe-keep").value = s.keep;
      document.getElementById("fe-keep-note").textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
      feResult("已保存保留数量：" + s.keep);
    }).catch(function (err) {
      feResult("保存保留数量失败：" + err.message);
    });
  }

  function feTarget() {
    var machine = feMachine();
    var path = document.getElementById("fe-path").value.trim();
    var dir = document.getElementById("fe-dir").value.trim();
    if (!machine) throw new Error("请先选目标主机");
    if (!path || !dir) throw new Error("请填目标父目录与前端包目录名");
    return { machine: machine, path: path, dir: dir };
  }

  function loadFeState() {
    var cur = document.getElementById("fe-current");
    var backups = document.getElementById("fe-backups");
    var records = document.getElementById("fe-records");
    var t;
    try { t = feTarget(); } catch (e) {
      var msg = e.message;
      [cur, backups, records].forEach(function (box) {
        if (box) box.textContent = msg;
      });
      return;
    }
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&dir=" + encodeURIComponent(t.dir);
    if (cur) cur.textContent = "加载中…";
    if (backups) backups.textContent = "加载中…";
    if (records) records.textContent = "加载中…";
    getJSON("/console/api/fe/state?" + q).then(function (st) {
      if (feMachine() !== t.machine) return;
      renderFeCurrent(st);
      renderFeBackups(t, st);
      renderFeRecords(st);
    }).catch(function (err) {
      [cur, backups, records].forEach(function (box) {
        if (!box) return;
        box.textContent = "";
        box.appendChild(errorBox(err.message));
      });
    });
  }

  function renderFeCurrent(st) {
    var box = document.getElementById("fe-current");
    if (!box) return;
    var c = st.current || {};
    var pairs = [
      ["目标路径", st.target],
      ["目录是否存在", c.exists ? "存在" : "不存在"],
      ["当前 zip", c.zipName || "—"],
      ["zip sha256", c.zipSha256 || "—"],
      ["上线时间", fmtTime(c.at)],
      ["历史副本保留数量", String(st.keep) + " 份"],
      ["最新可回退副本", st.latestBackup || "—"]
    ];
    var rows = pairs.map(function (pair) {
      return el("tr", null, [
        el("th", { scope: "row", text: pair[0] }),
        el("td", null, [el("span", { class: "mono", text: pair[1] })])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["项目", "值"], rows));
  }

  function renderFeBackups(t, st) {
    var box = document.getElementById("fe-backups");
    if (!box) return;
    var list = st.backups || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无历史副本"));
      return;
    }
    var trs = list.map(function (b) {
      var isLatest = b.name === st.latestBackup;
      var btn = el("button", {
        type: "button",
        class: isLatest ? "btn-approve" : "btn-quiet",
        text: isLatest ? "回退到此版本" : "不可回退"
      });
      if (isLatest) {
        btn.addEventListener("click", function () { rollbackFe(t, b.name); });
      } else {
        btn.disabled = true;
        btn.title = "仅可回退到上一个版本";
      }
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: b.name })]),
        el("td", { text: fmtSize(b.size) }),
        el("td", { text: fmtTime(b.modTime) }),
        el("td", null, [btn])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["副本名", "大小", "时间", "操作"], trs));
  }

  function renderFeRecords(st) {
    var box = document.getElementById("fe-records");
    if (!box) return;
    var list = st.records || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无上线记录"));
      return;
    }
    var trs = list.map(function (r) {
      var action = r.action === "deploy" ? "上线" : (r.action === "rollback" ? "回退" : r.action);
      var backup = r.backup ? r.backup + (r.backupCreated ? "（新建）" : "") : "—";
      return el("tr", null, [
        el("td", { text: fmtTime(r.time) }),
        el("td", { text: action }),
        el("td", { text: r.operator || "—" }),
        el("td", null, [el("span", { class: "mono", text: r.zipName || "—" })]),
        el("td", null, [el("span", { class: "mono", text: r.zipSha256 || "—" })]),
        el("td", null, [el("span", { class: "mono", text: backup })]),
        el("td", { text: r.message || "—" })
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["时间", "动作", "操作人", "zip", "sha256", "备份", "结果"], trs));
  }

  function uploadFe() {
    var t;
    try { t = feTarget(); } catch (e) { feResult(e.message); return; }
    var mark = document.getElementById("fe-mark").value.trim();
    var input = document.getElementById("fe-input");
    if (!input.files || !input.files.length) { feResult("请先选择前端 zip 包"); return; }
    var file = input.files[0];
    if (!/\.zip$/i.test(file.name)) { feResult("只能上传 .zip 压缩包"); return; }
    var btn = document.getElementById("fe-upload");
    btn.disabled = true;
    feResult("上传并上线中：" + file.name + "（" + fmtSize(file.size) + "）…");
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&dir=" + encodeURIComponent(t.dir) +
      "&mark=" + encodeURIComponent(mark) +
      "&zipName=" + encodeURIComponent(file.name);
    getJSON("/console/api/fe/upload?" + q, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
      body: file
    }).then(function (res) {
      btn.disabled = false;
      if (res.skipped) {
        feResult("未执行上传：" + res.message);
      } else {
        var msg = "上线成功：" + res.target;
        if (res.renamed) msg += "（解压目录 " + res.topDir + " 已重命名为 " + t.dir + "）";
        if (res.removed && res.removed.length) msg += "；已删除多余/垃圾项：" + res.removed.join("、");
        if (res.backup) msg += "；历史副本 " + res.backup + (res.backupCreated ? "（本次新建）" : "（当天已有，跳过新建）");
        else msg += "；首次上线无需备份";
        msg += "；现有历史副本 " + (res.backups || []).length + " 个";
        feResult(msg);
      }
      loadFeConfigs();
      loadFeState();
    }).catch(function (err) {
      btn.disabled = false;
      feResult("上线失败：" + err.message);
    });
  }

  function rollbackFe(t, backup) {
    if (!window.confirm("确认用历史副本 " + backup + " 回退 " + t.path + "/" + t.dir + "？只能回退到上一个版本。")) return;
    feResult("回退中…");
    getJSON("/console/api/fe/rollback", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: t.machine, path: t.path, dir: t.dir, backup: backup })
    }).then(function (res) {
      feResult("回退成功：" + res.target + " 已恢复到 " + res.backup);
      loadFeState();
    }).catch(function (err) {
      feResult("回退失败：" + err.message);
    });
  }


  function feBatchQueryURL() {
    var parts = [];
    [["ip", "fe-batch-ip"], ["path", "fe-batch-path"], ["mark", "fe-batch-mark"]].forEach(function (pair) {
      var n = document.getElementById(pair[1]);
      var v = n ? n.value.trim() : "";
      if (v) parts.push(pair[0] + "=" + encodeURIComponent(v));
    });
    return "/console/api/fe/batch/configs" + (parts.length ? "?" + parts.join("&") : "");
  }

  function selectedFeBatchItems() {
    return feBatchItems.filter(function (it) {
      return !!feBatchSelected[feBatchKey(it)];
    });
  }

  function feBatchMarkStatus(items) {
    var marks = [], seen = {}, empty = false;
    items.forEach(function (it) {
      var m = String(it.mark || "").trim();
      if (!m) { empty = true; return; }
      var k = m.toLowerCase();
      if (!seen[k]) { seen[k] = true; marks.push(m); }
    });
    if (empty) return "存在未设置标识的配置，禁止批量操作";
    if (marks.length > 1) return "勾选的配置标识不一致，禁止批量操作（需完全相同）：" + marks.join("、");
    return "";
  }

  function updateFeBatchButtons() {
    var selected = selectedFeBatchItems();
    var count = selected.length;
    var canEdit = hasPerm("fe.edit");
    var warn = count ? feBatchMarkStatus(selected) : "";
    if (count && !canEdit) warn = "没有编辑权限";
    feBatchWarn(warn);
    var upload = document.getElementById("fe-batch-upload");
    var clear = document.getElementById("fe-batch-clear");
    if (upload) upload.disabled = feBatchRunning || count === 0 || !canEdit || !!warn;
    if (clear) clear.disabled = feBatchRunning || count === 0;
    var note = document.getElementById("fe-batch-note");
    if (note) note.textContent = "共 " + feBatchItems.length + " 条" + (count ? "，已选 " + count + " 项" : "");
  }

  function syncFeBatchAll() {
    var all = document.getElementById("fe-batch-all");
    if (!all) return;
    var total = feBatchItems.length;
    var count = 0;
    feBatchItems.forEach(function (it) {
      if (feBatchSelected[feBatchKey(it)]) count++;
    });
    all.checked = total > 0 && count === total;
    all.indeterminate = count > 0 && count < total;
  }

  function renderFeBatch(errors) {
    feBatchLastErrors = errors || [];
    var box = document.getElementById("fe-batch-body");
    if (!box) return;
    if (feBatchLastErrors.length) {
      feBatchErrorsBox("未获取到配置的主机：\n" + feBatchLastErrors.map(function (e) {
        return (e.hostIp || e.machineId || "—") + "：" + (e.error || "读取失败");
      }).join("\n"));
    } else {
      feBatchErrorsBox("");
    }
    box.textContent = "";
    if (!feBatchItems.length) {
      box.appendChild(empty("没有匹配的配置"));
      updateFeBatchButtons();
      return;
    }
    var headCb = el("input", { type: "checkbox", id: "fe-batch-all", "aria-label": "全选当前筛选结果" });
    headCb.addEventListener("change", function () {
      feBatchItems.forEach(function (it) {
        var key = feBatchKey(it);
        if (headCb.checked) feBatchSelected[key] = true;
        else delete feBatchSelected[key];
      });
      renderFeBatch(feBatchLastErrors);
    });
    var trs = feBatchItems.map(function (it) {
      var key = feBatchKey(it);
      var cb = el("input", { type: "checkbox", class: "batch-check", "aria-label": "选择 " + (it.mark || it.id) });
      cb.checked = !!feBatchSelected[key];
      cb.addEventListener("change", function () {
        if (cb.checked) feBatchSelected[key] = true;
        else delete feBatchSelected[key];
        updateFeBatchButtons();
        syncFeBatchAll();
      });
      var ip = el("td", null, [
        el("div", { class: "mono", text: it.hostIp || "—" }),
        el("div", { class: "chart-latest mono", text: it.machineId || "" })
      ]);
      return el("tr", null, [
        el("td", { class: "batch-check-cell" }, [cb]),
        ip,
        el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
        el("td", null, [el("span", { class: "mono", text: it.path })]),
        el("td", null, [el("span", { class: "mono", text: it.dir })]),
        el("td", { text: it.note || "—" }),
        el("td", { text: fmtTime(it.updatedAt) })
      ]);
    });
    var thead = el("thead", null, [el("tr", null, [
      el("th", { scope: "col", class: "batch-check-cell" }, [headCb]),
      el("th", { scope: "col", text: "IP 地址" }),
      el("th", { scope: "col", text: "标识" }),
      el("th", { scope: "col", text: "目标父目录" }),
      el("th", { scope: "col", text: "前端包目录" }),
      el("th", { scope: "col", text: "备注" }),
      el("th", { scope: "col", text: "更新时间" })
    ])]);
    box.appendChild(el("table", null, [thead, el("tbody", null, trs)]));
    updateFeBatchButtons();
    syncFeBatchAll();
  }

  function loadFeBatch(keepResult) {
    var box = document.getElementById("fe-batch-body");
    if (!box) return;
    if (!keepResult) {
      feBatchResult("");
      feBatchWarn("");
      feBatchErrorsBox("");
    }
    feBatchSelected = {};
    feBatchItems = [];
    box.textContent = "加载中…";
    updateFeBatchButtons();
    var seq = ++feBatchReqSeq;
    getJSON(feBatchQueryURL()).then(function (data) {
      if (seq !== feBatchReqSeq) return;
      feBatchItems = (data && data.items) || [];
      renderFeBatch((data && data.errors) || []);
    }).catch(function (err) {
      if (seq !== feBatchReqSeq) return;
      box.textContent = "";
      box.appendChild(errorBox(err.message));
      feBatchItems = [];
      feBatchSelected = {};
      updateFeBatchButtons();
    });
  }

  function runFeBatchUpload() {
    if (feBatchRunning) return;
    if (!hasPerm("fe.edit")) { feBatchResult("没有编辑权限"); return; }
    var targets = selectedFeBatchItems();
    if (!targets.length) { feBatchResult("请先勾选配置"); return; }
    var warn = feBatchMarkStatus(targets);
    if (warn) { feBatchWarn(warn); feBatchResult(warn); return; }
    var input = document.getElementById("fe-batch-input");
    if (!input.files || !input.files.length) { feBatchResult("请先选择前端 zip 包"); return; }
    var file = input.files[0];
    if (!/\.zip$/i.test(file.name)) { feBatchResult("只能上传 .zip 压缩包"); return; }
    feBatchRunning = true;
    updateFeBatchButtons();
    feBatchResult("正在批量上传并上线… 0 / " + targets.length);
    var chunks = [];
    for (var i = 0; i < targets.length; i += 5) chunks.push(targets.slice(i, i + 5));
    var results = [];
    var done = 0;
    function finish() {
      var ok = 0, fail = 0, skip = 0, lines = [];
      results.forEach(function (r) {
        var head = (r.hostIp || r.machineId || "—") + " / " + (r.mark || r.id || "—") + " / " + (r.path || "—") + (r.dir ? "/" + r.dir : "");
        if (r.ok) {
          if (r.skipped) {
            skip++;
            lines.push("[跳过] " + head + (r.message ? "：" + r.message : ""));
          } else {
            ok++;
            var line = "[成功] " + head;
            if (r.backup) line += "；历史副本 " + r.backup;
            lines.push(line);
          }
        } else {
          fail++;
          lines.push("[失败] " + head + "：" + (r.error || "执行失败"));
        }
      });
      feBatchResult("批量上传完成：成功 " + ok + "，跳过 " + skip + "，失败 " + fail + "\n" + lines.join("\n"));
      feBatchRunning = false;
      updateFeBatchButtons();
      loadFeBatch(true);
    }
    function sendChunk(idx) {
      if (idx >= chunks.length) { finish(); return; }
      var q = "items=" + encodeURIComponent(JSON.stringify(chunks[idx].map(function (it) {
        return { machineId: it.machineId, id: it.id };
      }))) + "&zipName=" + encodeURIComponent(file.name);
      getJSON("/console/api/fe/batch/upload?" + q, {
        method: "POST",
        headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
        body: file
      }).then(function (res) {
        results = results.concat((res && res.results) || []);
        done += chunks[idx].length;
        feBatchResult("正在批量上传并上线… " + Math.min(done, targets.length) + " / " + targets.length);
        sendChunk(idx + 1);
      }).catch(function (err) {
        feBatchRunning = false;
        updateFeBatchButtons();
        feBatchResult("批量上传失败：" + err.message);
        loadFeBatch(true);
      });
    }
    sendChunk(0);
  }

  // ── 后端上线 ──────────────────────────────
  // 目录模式与单文件模式共用"后端上线"菜单；目录模式复用前端上线的发布
  // 语义，但配置清单/保留数量独立；单文件模式增加停/启进程脚本与失败回滚。

  var beMode = "dir";
  var beDirEditingId = null;
  var beFileEditingId = null;
  var beFileSelectedId = "";
  var beTab = "main";
  var beBatchMode = "dir";
  var beBatchItems = [];
  var beBatchSelected = {};
  var beBatchLastErrors = [];
  var beBatchRunning = false;
  var beBatchReqSeq = 0;

  function beBatchKey(it) {
    return String(it.machineId || "") + "\u0000" + String(it.id || "");
  }

  function beBatchWarn(msg) {
    var box = document.getElementById("be-batch-warn");
    if (box) box.textContent = msg || "";
  }

  function beBatchResult(msg) {
    var box = document.getElementById("be-batch-result");
    if (box) box.textContent = msg || "";
  }

  function beBatchErrorsBox(msg) {
    var box = document.getElementById("be-batch-errors");
    if (box) box.textContent = msg || "";
  }

  function applyBeTab() {
    Array.prototype.forEach.call(
      document.querySelectorAll("#be-tabs button[data-be-tab]"),
      function (b) {
        var active = b.getAttribute("data-be-tab") === beTab;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
    );
    var main = document.getElementById("be-main");
    var batch = document.getElementById("be-batch");
    if (main) main.hidden = beTab !== "main";
    if (batch) batch.hidden = beTab !== "batch";
  }

  function beMachine() {
    var sel = document.getElementById("be-machine");
    return sel ? sel.value : "";
  }

  function beDirResult(msg) {
    var box = document.getElementById("be-dir-result");
    if (box) box.textContent = msg || "";
  }

  function beFileResult(msg) {
    var box = document.getElementById("be-file-result");
    if (box) box.textContent = msg || "";
  }

  function loadBe() {
    var sel = document.getElementById("be-machine");
    if (!sel) return;
    applyBeTab();
    var prev = sel.value;
    getJSON("/console/api/machines").then(function (rows) {
      setMachineOptions("be", rows, prev);
      if (beTab === "batch") {
        loadBeBatch(false);
      } else {
        loadBeForMachine();
      }
    }).catch(function (err) {
      if (beTab === "batch") {
        beBatchResult("读主机列表失败：" + err.message);
      } else {
        beDirResult("读主机列表失败：" + err.message);
      }
    });
  }

  function switchBeTab(tab) {
    if (tab !== "batch") tab = "main";
    if (beTab === tab) return;
    beTab = tab;
    applyBeTab();
    if (beTab === "batch") {
      loadBeBatch(false);
    } else {
      loadBeForMachine();
    }
  }

  function refreshBeTab() {
    if (beTab === "batch") {
      loadBeBatch(false);
    } else {
      loadBe();
    }
  }

  function setBeMode(mode) {
    beMode = mode === "file" ? "file" : "dir";
    var dirPanel = document.getElementById("be-dir-panel");
    var filePanel = document.getElementById("be-file-panel");
    if (dirPanel) dirPanel.hidden = beMode !== "dir";
    if (filePanel) filePanel.hidden = beMode !== "file";
    var box = document.getElementById("be-mode");
    if (box) {
      Array.prototype.forEach.call(box.querySelectorAll("button[data-mode]"), function (b) {
        b.classList.toggle("is-active", b.getAttribute("data-mode") === beMode);
      });
    }
  }

  function resetBeDirConfigForm() {
    beDirEditingId = null;
    document.getElementById("be-dir-cfg-mark").value = "";
    document.getElementById("be-dir-cfg-path").value = "";
    document.getElementById("be-dir-cfg-dir").value = "";
    document.getElementById("be-dir-cfg-note").value = "";
    document.getElementById("be-dir-cfg-save").textContent = "新增配置";
    var title = document.getElementById("be-dir-cfg-modal-title");
    if (title) title.textContent = "新增配置";
    setFormModalResult("be-dir-cfg-modal-result", "", false);
  }

  function resetBeFileConfigForm() {
    beFileEditingId = null;
    document.getElementById("be-file-cfg-mark").value = "";
    document.getElementById("be-file-cfg-path").value = "";
    document.getElementById("be-file-cfg-name").value = "";
    document.getElementById("be-file-cfg-stop").value = "";
    document.getElementById("be-file-cfg-start").value = "";
    document.getElementById("be-file-cfg-note").value = "";
    document.getElementById("be-file-cfg-save").textContent = "新增配置";
    var title = document.getElementById("be-file-cfg-modal-title");
    if (title) title.textContent = "新增配置";
    setFormModalResult("be-file-cfg-modal-result", "", false);
  }

  function loadBeForMachine() {
    resetBeDirConfigForm();
    resetBeFileConfigForm();
    beFileSelectedId = "";
    ["be-dir-mark", "be-dir-path", "be-dir-dir", "be-file-mark", "be-file-path", "be-file-name", "be-file-stop", "be-file-start", "be-file-note"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.value = "";
    });
    beDirResult("");
    beFileResult("");
    if (!beMachine()) {
      ["be-dir-config-body", "be-dir-current", "be-dir-backups", "be-dir-records", "be-file-config-body", "be-file-current", "be-file-backups", "be-file-records"].forEach(function (id) {
        var n = document.getElementById(id);
        if (n) n.textContent = "先选目标主机";
      });
      ["be-dir-keep-note", "be-file-keep-note", "be-dir-config-note", "be-file-config-note"].forEach(function (id) {
        var n = document.getElementById(id);
        if (n) n.textContent = "先选目标主机";
      });
      return;
    }
    loadBeDirConfigs();
    loadBeDirSettings();
    loadBeDirState();
    loadBeFileConfigs();
    loadBeFileSettings();
    loadBeFileState();
  }

  // ── 目录模式 ──────────────────────────────

  function loadBeDirConfigs() {
    var box = document.getElementById("be-dir-config-body");
    var note = document.getElementById("be-dir-config-note");
    var machine = beMachine();
    if (!box) return;
    if (!machine) { box.textContent = "先选目标主机"; if (note) note.textContent = ""; return; }
    box.textContent = "加载中…";
    getJSON("/console/api/be/dir/config?machineId=" + encodeURIComponent(machine)).then(function (data) {
      if (beMachine() !== machine) return;
      var items = (data && data.items) || [];
      if (note) note.textContent = "共 " + items.length + " 条（保存在目标主机 agent.json）";
      if (!items.length) {
        box.textContent = "";
        box.appendChild(empty("暂无配置，上传成功后会自动加入"));
        return;
      }
      var trs = items.map(function (it) {
        var use = el("button", { type: "button", class: "btn-quiet", text: "使用", onclick: function () {
          document.getElementById("be-dir-mark").value = it.mark || "";
          document.getElementById("be-dir-path").value = it.path;
          document.getElementById("be-dir-dir").value = it.dir;
          beDirResult("已选择目标：" + it.path + "/" + it.dir);
          loadBeDirState();
        } });
        var edit = el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () {
          beDirEditingId = it.id;
          document.getElementById("be-dir-cfg-mark").value = it.mark || "";
          document.getElementById("be-dir-cfg-path").value = it.path;
          document.getElementById("be-dir-cfg-dir").value = it.dir;
          document.getElementById("be-dir-cfg-note").value = it.note || "";
          document.getElementById("be-dir-cfg-save").textContent = "保存修改";
          document.getElementById("be-dir-cfg-modal-title").textContent = "编辑配置";
          setFormModalResult("be-dir-cfg-modal-result", "", false);
          openFormModal("be-dir-cfg-modal");
        } });
        var del = el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () {
          if (!window.confirm("删除配置 " + it.path + "/" + it.dir + "？")) return;
          getJSON("/console/api/be/dir/config?machineId=" + encodeURIComponent(machine) + "&id=" + encodeURIComponent(it.id), { method: "DELETE" }).then(function () {
            beDirResult("已删除配置：" + it.path + "/" + it.dir);
            loadBeDirConfigs();
          }).catch(function (err) {
            beDirResult("删除配置失败：" + err.message);
          });
        } });
        return el("tr", null, [
          el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
          el("td", null, [el("span", { class: "mono", text: it.path })]),
          el("td", null, [el("span", { class: "mono", text: it.dir })]),
          el("td", { text: it.note || "—" }),
          el("td", { text: fmtTime(it.updatedAt) }),
          el("td", null, [el("div", { class: "actions" }, [use, edit, del])])
        ]);
      });
      box.textContent = "";
      box.appendChild(table(["标识", "目标父目录", "目录名", "备注", "更新时间", "操作"], trs));
    }).catch(function (err) {
      box.textContent = "";
      box.appendChild(errorBox(err.message));
    });
  }

  function saveBeDirConfig() {
    var machine = beMachine();
    if (!machine) { setFormModalResult("be-dir-cfg-modal-result", "请先选目标主机", true); return; }
    var mark = document.getElementById("be-dir-cfg-mark").value.trim();
    var path = document.getElementById("be-dir-cfg-path").value.trim();
    var dir = document.getElementById("be-dir-cfg-dir").value.trim();
    var note = document.getElementById("be-dir-cfg-note").value.trim();
    if (!mark) { setFormModalResult("be-dir-cfg-modal-result", "请填写标识", true); return; }
    if (!path || !dir) { setFormModalResult("be-dir-cfg-modal-result", "请填目标父目录与目录名", true); return; }
    var editing = !!beDirEditingId;
    var body = { machineId: machine, mark: mark, path: path, dir: dir, note: note };
    if (editing) body.id = beDirEditingId;
    getJSON("/console/api/be/dir/config", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var it = res && res.item;
      resetBeDirConfigForm();
      closeFormModal("be-dir-cfg-modal");
      beDirResult((editing ? "已保存配置：" : "已新增配置：") + (it ? it.path + "/" + it.dir : path + "/" + dir));
      if (it) {
        document.getElementById("be-dir-mark").value = it.mark || "";
        document.getElementById("be-dir-path").value = it.path;
        document.getElementById("be-dir-dir").value = it.dir;
      }
      loadBeDirConfigs();
      loadBeDirState();
    }).catch(function (err) {
      setFormModalResult("be-dir-cfg-modal-result", "保存配置失败：" + err.message, true);
    });
  }

  function loadBeDirSettings() {
    var machine = beMachine();
    var note = document.getElementById("be-dir-keep-note");
    var input = document.getElementById("be-dir-keep");
    if (!note || !input) return;
    if (!machine) { note.textContent = "先选目标主机"; return; }
    getJSON("/console/api/be/dir/settings?machineId=" + encodeURIComponent(machine)).then(function (s) {
      if (beMachine() !== machine) return;
      input.value = s.keep;
      note.textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
    }).catch(function (err) {
      if (beMachine() !== machine) return;
      note.textContent = "读设置失败：" + err.message;
    });
  }

  function saveBeDirKeep() {
    var machine = beMachine();
    if (!machine) { beDirResult("请先选目标主机"); return; }
    var keep = parseInt(document.getElementById("be-dir-keep").value, 10);
    if (isNaN(keep) || keep < 1 || keep > 50) { beDirResult("保留数量必须在 1~50 之间"); return; }
    getJSON("/console/api/be/dir/settings", {
      method: "PUT",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: machine, keep: keep })
    }).then(function (s) {
      document.getElementById("be-dir-keep").value = s.keep;
      document.getElementById("be-dir-keep-note").textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
      beDirResult("已保存保留数量：" + s.keep);
    }).catch(function (err) {
      beDirResult("保存保留数量失败：" + err.message);
    });
  }

  function beDirTarget() {
    var machine = beMachine();
    var mark = document.getElementById("be-dir-mark").value.trim();
    var path = document.getElementById("be-dir-path").value.trim();
    var dir = document.getElementById("be-dir-dir").value.trim();
    if (!machine) throw new Error("请先选目标主机");
    if (!path || !dir) throw new Error("请填目标父目录与目录名");
    return { machine: machine, mark: mark, path: path, dir: dir };
  }

  function loadBeDirState() {
    var cur = document.getElementById("be-dir-current");
    var backups = document.getElementById("be-dir-backups");
    var records = document.getElementById("be-dir-records");
    var t;
    try { t = beDirTarget(); } catch (e) {
      var msg = e.message;
      [cur, backups, records].forEach(function (box) { if (box) box.textContent = msg; });
      return;
    }
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&dir=" + encodeURIComponent(t.dir);
    if (cur) cur.textContent = "加载中…";
    if (backups) backups.textContent = "加载中…";
    if (records) records.textContent = "加载中…";
    getJSON("/console/api/be/dir/state?" + q).then(function (st) {
      if (beMachine() !== t.machine) return;
      renderBeDirCurrent(st);
      renderBeDirBackups(t, st);
      renderBeDirRecords(st);
    }).catch(function (err) {
      [cur, backups, records].forEach(function (box) {
        if (!box) return;
        box.textContent = "";
        box.appendChild(errorBox(err.message));
      });
    });
  }

  function renderBeDirCurrent(st) {
    var box = document.getElementById("be-dir-current");
    if (!box) return;
    var c = st.current || {};
    var pairs = [
      ["目标路径", st.target],
      ["目录是否存在", c.exists ? "存在" : "不存在"],
      ["当前 zip", c.zipName || "—"],
      ["zip sha256", c.zipSha256 || "—"],
      ["上线时间", fmtTime(c.at)],
      ["历史副本保留数量", String(st.keep) + " 份"],
      ["最新可回退副本", st.latestBackup || "—"]
    ];
    var rows = pairs.map(function (pair) {
      return el("tr", null, [
        el("th", { scope: "row", text: pair[0] }),
        el("td", null, [el("span", { class: "mono", text: pair[1] })])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["项目", "值"], rows));
  }

  function renderBeDirBackups(t, st) {
    var box = document.getElementById("be-dir-backups");
    if (!box) return;
    var list = st.backups || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无历史副本"));
      return;
    }
    var trs = list.map(function (b) {
      var isLatest = b.name === st.latestBackup;
      var btn = el("button", {
        type: "button", class: isLatest ? "btn-approve" : "btn-quiet",
        text: isLatest ? "回退到此版本" : "不可回退"
      });
      if (isLatest) btn.addEventListener("click", function () { rollbackBeDir(t, b.name); });
      else { btn.disabled = true; btn.title = "仅可回退到上一个版本"; }
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: b.name })]),
        el("td", { text: fmtSize(b.size) }),
        el("td", { text: fmtTime(b.modTime) }),
        el("td", null, [btn])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["副本名", "大小", "时间", "操作"], trs));
  }

  function renderBeDirRecords(st) {
    var box = document.getElementById("be-dir-records");
    if (!box) return;
    var list = st.records || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无上线记录"));
      return;
    }
    var trs = list.map(function (r) {
      var action = r.action === "deploy" ? "上线" : (r.action === "rollback" ? "回退" : r.action);
      var backup = r.backup ? r.backup + (r.backupCreated ? "（新建）" : "") : "—";
      return el("tr", null, [
        el("td", { text: fmtTime(r.time) }),
        el("td", { text: action }),
        el("td", { text: r.operator || "—" }),
        el("td", null, [el("span", { class: "mono", text: r.zipName || "—" })]),
        el("td", null, [el("span", { class: "mono", text: r.zipSha256 || "—" })]),
        el("td", null, [el("span", { class: "mono", text: backup })]),
        el("td", { text: r.message || "—" })
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["时间", "动作", "操作人", "zip", "sha256", "备份", "结果"], trs));
  }

  function uploadBeDir() {
    var t;
    try { t = beDirTarget(); } catch (e) { beDirResult(e.message); return; }
    var input = document.getElementById("be-dir-input");
    if (!input.files || !input.files.length) { beDirResult("请先选择 zip 包"); return; }
    var file = input.files[0];
    if (!/\.zip$/i.test(file.name)) { beDirResult("只能上传 .zip 压缩包"); return; }
    var btn = document.getElementById("be-dir-upload");
    btn.disabled = true;
    beDirResult("上传并上线中：" + file.name + "（" + fmtSize(file.size) + "）…");
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&dir=" + encodeURIComponent(t.dir) +
      "&mark=" + encodeURIComponent(t.mark || "") +
      "&zipName=" + encodeURIComponent(file.name);
    getJSON("/console/api/be/dir/upload?" + q, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
      body: file
    }).then(function (res) {
      btn.disabled = false;
      if (res.skipped) {
        beDirResult("未执行上传：" + res.message);
      } else {
        var msg = "上线成功：" + res.target;
        if (res.renamed) msg += "（解压目录 " + res.topDir + " 已重命名为 " + t.dir + "）";
        if (res.removed && res.removed.length) msg += "；已删除多余/垃圾项：" + res.removed.join("、");
        if (res.backup) msg += "；历史副本 " + res.backup + (res.backupCreated ? "（本次新建）" : "（当天已有，跳过新建）");
        else msg += "；首次上线无需备份";
        msg += "；现有历史副本 " + (res.backups || []).length + " 个；上传 zip 已清理";
        beDirResult(msg);
      }
      loadBeDirConfigs();
      loadBeDirState();
    }).catch(function (err) {
      btn.disabled = false;
      beDirResult("上线失败：" + err.message);
    });
  }

  function rollbackBeDir(t, backup) {
    if (!window.confirm("确认用历史副本 " + backup + " 回退 " + t.path + "/" + t.dir + "？只能回退到上一个版本。")) return;
    beDirResult("回退中…");
    getJSON("/console/api/be/dir/rollback", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: t.machine, path: t.path, dir: t.dir, backup: backup })
    }).then(function (res) {
      beDirResult("回退成功：" + res.target + " 已恢复到 " + res.backup);
      loadBeDirState();
    }).catch(function (err) {
      beDirResult("回退失败：" + err.message);
    });
  }

  // ── 单文件模式 ────────────────────────────

  function loadBeFileConfigs() {
    var box = document.getElementById("be-file-config-body");
    var note = document.getElementById("be-file-config-note");
    var machine = beMachine();
    if (!box) return;
    if (!machine) { box.textContent = "先选目标主机"; if (note) note.textContent = ""; return; }
    box.textContent = "加载中…";
    getJSON("/console/api/be/file/config?machineId=" + encodeURIComponent(machine)).then(function (data) {
      if (beMachine() !== machine) return;
      var items = (data && data.items) || [];
      if (note) note.textContent = "共 " + items.length + " 条（保存在目标主机 agent.json）";
      if (!items.length) {
        box.textContent = "";
        box.appendChild(empty("暂无配置，上线成功后会自动加入"));
        return;
      }
      var trs = items.map(function (it) {
        var use = el("button", { type: "button", class: "btn-quiet", text: "使用", onclick: function () {
          beFileSelectedId = it.id;
          document.getElementById("be-file-mark").value = it.mark || "";
          document.getElementById("be-file-path").value = it.path;
          document.getElementById("be-file-name").value = it.fileName;
          document.getElementById("be-file-stop").value = it.stopScript;
          document.getElementById("be-file-start").value = it.startScript;
          document.getElementById("be-file-note").value = it.note || "";
          beFileResult("已选择目标：" + it.path + "/" + it.fileName);
          loadBeFileState();
        } });
        var edit = el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () {
          beFileEditingId = it.id;
          document.getElementById("be-file-cfg-mark").value = it.mark || "";
          document.getElementById("be-file-cfg-path").value = it.path;
          document.getElementById("be-file-cfg-name").value = it.fileName;
          document.getElementById("be-file-cfg-stop").value = it.stopScript;
          document.getElementById("be-file-cfg-start").value = it.startScript;
          document.getElementById("be-file-cfg-note").value = it.note || "";
          document.getElementById("be-file-cfg-save").textContent = "保存修改";
          document.getElementById("be-file-cfg-modal-title").textContent = "编辑配置";
          setFormModalResult("be-file-cfg-modal-result", "", false);
          openFormModal("be-file-cfg-modal");
        } });
        var del = el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () {
          if (!window.confirm("删除配置 " + it.path + "/" + it.fileName + "？")) return;
          getJSON("/console/api/be/file/config?machineId=" + encodeURIComponent(machine) + "&id=" + encodeURIComponent(it.id), { method: "DELETE" }).then(function () {
            beFileResult("已删除配置：" + it.path + "/" + it.fileName);
            loadBeFileConfigs();
          }).catch(function (err) {
            beFileResult("删除配置失败：" + err.message);
          });
        } });
        return el("tr", null, [
          el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
          el("td", null, [el("span", { class: "mono", text: it.path })]),
          el("td", null, [el("span", { class: "mono", text: it.fileName })]),
          el("td", null, [el("span", { class: "mono", text: it.stopScript })]),
          el("td", null, [el("span", { class: "mono", text: it.startScript })]),
          el("td", { text: it.note || "—" }),
          el("td", { text: fmtTime(it.updatedAt) }),
          el("td", null, [el("div", { class: "actions" }, [use, edit, del])])
        ]);
      });
      box.textContent = "";
      box.appendChild(table(["标识", "目标路径", "文件名", "停进程脚本", "启动进程脚本", "备注", "更新时间", "操作"], trs));
    }).catch(function (err) {
      box.textContent = "";
      box.appendChild(errorBox(err.message));
    });
  }

  function saveBeFileConfig() {
    var machine = beMachine();
    if (!machine) { setFormModalResult("be-file-cfg-modal-result", "请先选目标主机", true); return; }
    var mark = document.getElementById("be-file-cfg-mark").value.trim();
    var path = document.getElementById("be-file-cfg-path").value.trim();
    var fileName = document.getElementById("be-file-cfg-name").value.trim();
    var stopScript = document.getElementById("be-file-cfg-stop").value.trim();
    var startScript = document.getElementById("be-file-cfg-start").value.trim();
    var note = document.getElementById("be-file-cfg-note").value.trim();
    if (!mark) { setFormModalResult("be-file-cfg-modal-result", "请填写标识", true); return; }
    if (!path || !fileName || !stopScript || !startScript) {
      setFormModalResult("be-file-cfg-modal-result", "请填路径、文件名、停进程脚本、启动进程脚本", true);
      return;
    }
    var editing = !!beFileEditingId;
    var body = { machineId: machine, mark: mark, path: path, fileName: fileName, stopScript: stopScript, startScript: startScript, note: note };
    if (editing) body.id = beFileEditingId;
    getJSON("/console/api/be/file/config", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var it = res && res.item;
      resetBeFileConfigForm();
      closeFormModal("be-file-cfg-modal");
      beFileResult((editing ? "已保存配置：" : "已新增配置：") + (it ? it.path + "/" + it.fileName : path + "/" + fileName));
      if (it) {
        beFileSelectedId = it.id;
        document.getElementById("be-file-mark").value = it.mark || "";
        document.getElementById("be-file-path").value = it.path;
        document.getElementById("be-file-name").value = it.fileName;
        document.getElementById("be-file-stop").value = it.stopScript;
        document.getElementById("be-file-start").value = it.startScript;
        document.getElementById("be-file-note").value = it.note || "";
      }
      loadBeFileConfigs();
      loadBeFileState();
    }).catch(function (err) {
      setFormModalResult("be-file-cfg-modal-result", "保存配置失败：" + err.message, true);
    });
  }

  function loadBeFileSettings() {
    var machine = beMachine();
    var note = document.getElementById("be-file-keep-note");
    var input = document.getElementById("be-file-keep");
    if (!note || !input) return;
    if (!machine) { note.textContent = "先选目标主机"; return; }
    getJSON("/console/api/be/file/settings?machineId=" + encodeURIComponent(machine)).then(function (s) {
      if (beMachine() !== machine) return;
      input.value = s.keep;
      note.textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
    }).catch(function (err) {
      if (beMachine() !== machine) return;
      note.textContent = "读设置失败：" + err.message;
    });
  }

  function saveBeFileKeep() {
    var machine = beMachine();
    if (!machine) { beFileResult("请先选目标主机"); return; }
    var keep = parseInt(document.getElementById("be-file-keep").value, 10);
    if (isNaN(keep) || keep < 1 || keep > 50) { beFileResult("保留数量必须在 1~50 之间"); return; }
    getJSON("/console/api/be/file/settings", {
      method: "PUT",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ machineId: machine, keep: keep })
    }).then(function (s) {
      document.getElementById("be-file-keep").value = s.keep;
      document.getElementById("be-file-keep-note").textContent = "当前 " + s.keep + " 份（保存在主机 agent.json）";
      beFileResult("已保存保留数量：" + s.keep);
    }).catch(function (err) {
      beFileResult("保存保留数量失败：" + err.message);
    });
  }

  function beFileTarget() {
    var machine = beMachine();
    var mark = document.getElementById("be-file-mark").value.trim();
    var path = document.getElementById("be-file-path").value.trim();
    var fileName = document.getElementById("be-file-name").value.trim();
    var stopScript = document.getElementById("be-file-stop").value.trim();
    var startScript = document.getElementById("be-file-start").value.trim();
    var note = document.getElementById("be-file-note").value.trim();
    if (!machine) throw new Error("请先选目标主机");
    if (!path || !fileName) throw new Error("请填目标路径与文件名");
    return { machine: machine, mark: mark, path: path, fileName: fileName, stopScript: stopScript, startScript: startScript, note: note };
  }

  function loadBeFileState() {
    var cur = document.getElementById("be-file-current");
    var backups = document.getElementById("be-file-backups");
    var records = document.getElementById("be-file-records");
    var t;
    try { t = beFileTarget(); } catch (e) {
      var msg = e.message;
      [cur, backups, records].forEach(function (box) { if (box) box.textContent = msg; });
      return;
    }
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&fileName=" + encodeURIComponent(t.fileName);
    if (cur) cur.textContent = "加载中…";
    if (backups) backups.textContent = "加载中…";
    if (records) records.textContent = "加载中…";
    getJSON("/console/api/be/file/state?" + q).then(function (st) {
      if (beMachine() !== t.machine) return;
      renderBeFileCurrent(st);
      renderBeFileBackups(t, st);
      renderBeFileRecords(st);
    }).catch(function (err) {
      [cur, backups, records].forEach(function (box) {
        if (!box) return;
        box.textContent = "";
        box.appendChild(errorBox(err.message));
      });
    });
  }

  function renderBeFileCurrent(st) {
    var box = document.getElementById("be-file-current");
    if (!box) return;
    var c = st.current || {};
    var pairs = [
      ["目标路径", st.target],
      ["文件是否存在", c.exists ? "存在" : "不存在"],
      ["当前大小", c.exists ? fmtSize(c.size) : "—"],
      ["当前修改时间", c.exists ? fmtTime(c.modTime) : "—"],
      ["历史备份保留数量", String(st.keep) + " 份"],
      ["最新可回退备份", st.latestBackup || "—"]
    ];
    var rows = pairs.map(function (pair) {
      return el("tr", null, [
        el("th", { scope: "row", text: pair[0] }),
        el("td", null, [el("span", { class: "mono", text: pair[1] })])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["项目", "值"], rows));
  }

  function renderBeFileBackups(t, st) {
    var box = document.getElementById("be-file-backups");
    if (!box) return;
    var list = st.backups || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无历史备份"));
      return;
    }
    var trs = list.map(function (b) {
      var isLatest = b.name === st.latestBackup;
      var btn = el("button", {
        type: "button", class: isLatest ? "btn-approve" : "btn-quiet",
        text: isLatest ? "回退到此版本" : "不可回退"
      });
      if (isLatest) btn.addEventListener("click", function () { rollbackBeFile(t, b.name); });
      else { btn.disabled = true; btn.title = "仅可回退到上一个版本"; }
      return el("tr", null, [
        el("td", null, [el("span", { class: "mono", text: b.name })]),
        el("td", { text: fmtSize(b.size) }),
        el("td", { text: fmtTime(b.modTime) }),
        el("td", null, [btn])
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["备份名", "大小", "时间", "操作"], trs));
  }

  function renderBeFileRecords(st) {
    var box = document.getElementById("be-file-records");
    if (!box) return;
    var list = st.records || [];
    if (!list.length) {
      box.textContent = "";
      box.appendChild(empty("暂无上线记录"));
      return;
    }
    var trs = list.map(function (r) {
      var action = r.action === "deploy" ? "上线" : (r.action === "rollback" ? "回退" : r.action);
      var backup = r.backup ? r.backup + (r.backupCreated ? "（新建）" : "") : "—";
      return el("tr", null, [
        el("td", { text: fmtTime(r.time) }),
        el("td", { text: action }),
        el("td", { text: r.operator || "—" }),
        el("td", null, [el("span", { class: "mono", text: r.fileName || "—" })]),
        el("td", { text: r.size ? fmtSize(r.size) : "—" }),
        el("td", null, [el("span", { class: "mono", text: r.sha256 || "—" })]),
        el("td", null, [el("span", { class: "mono", text: backup })]),
        el("td", { text: r.message || "—" })
      ]);
    });
    box.textContent = "";
    box.appendChild(table(["时间", "动作", "操作人", "文件名", "大小", "sha256", "备份", "结果"], trs));
  }

  function uploadBeFile() {
    var t;
    try { t = beFileTarget(); } catch (e) { beFileResult(e.message); return; }
    if (!t.stopScript || !t.startScript) { beFileResult("请填停进程脚本与启动进程脚本"); return; }
    var input = document.getElementById("be-file-input");
    if (!input.files || !input.files.length) { beFileResult("请先选择要上线的文件"); return; }
    var file = input.files[0];
    var btn = document.getElementById("be-file-upload");
    btn.disabled = true;
    beFileResult("上传并上线中：" + file.name + "（" + fmtSize(file.size) + "）…");
    var q = "machineId=" + encodeURIComponent(t.machine) +
      "&path=" + encodeURIComponent(t.path) +
      "&fileName=" + encodeURIComponent(t.fileName) +
      "&stopScript=" + encodeURIComponent(t.stopScript) +
      "&startScript=" + encodeURIComponent(t.startScript) +
      "&note=" + encodeURIComponent(t.note) +
      "&mark=" + encodeURIComponent(t.mark || "") +
      "&configId=" + encodeURIComponent(beFileSelectedId || "");
    getJSON("/console/api/be/file/upload?" + q, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
      body: file
    }).then(function (res) {
      btn.disabled = false;
      var msg = "上线成功：" + res.target;
      if (res.backup) msg += "；历史备份 " + res.backup + (res.backupCreated ? "（本次新建）" : "（当天已有，跳过新建）");
      else msg += "；首次上线无需备份";
      msg += "；现有历史备份 " + (res.backups || []).length + " 个";
      if (res.config && res.config.id) beFileSelectedId = res.config.id;
      beFileResult(msg);
      loadBeFileConfigs();
      loadBeFileState();
    }).catch(function (err) {
      btn.disabled = false;
      beFileResult("上线失败：" + err.message);
    });
  }

  function rollbackBeFile(t, backup) {
    if (!window.confirm("确认用历史备份 " + backup + " 回退 " + t.path + "/" + t.fileName + "？只能回退到上一个版本。")) return;
    beFileResult("回退中…");
    getJSON("/console/api/be/file/rollback", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        machineId: t.machine, path: t.path, fileName: t.fileName, backup: backup,
        stopScript: t.stopScript, startScript: t.startScript
      })
    }).then(function (res) {
      beFileResult("回退成功：" + res.target + " 已恢复到 " + res.backup);
      loadBeFileState();
    }).catch(function (err) {
      beFileResult("回退失败：" + err.message);
    });
  }


  function beBatchBaseURL() {
    return beBatchMode === "file" ? "/console/api/be/file/batch" : "/console/api/be/dir/batch";
  }

  function beBatchQueryURL() {
    var parts = [];
    [["ip", "be-batch-ip"], ["path", "be-batch-path"], ["mark", "be-batch-mark"]].forEach(function (pair) {
      var n = document.getElementById(pair[1]);
      var v = n ? n.value.trim() : "";
      if (v) parts.push(pair[0] + "=" + encodeURIComponent(v));
    });
    return beBatchBaseURL() + "/configs" + (parts.length ? "?" + parts.join("&") : "");
  }

  function selectedBeBatchItems() {
    return beBatchItems.filter(function (it) {
      return !!beBatchSelected[beBatchKey(it)];
    });
  }

  function beBatchMarkStatus(items) {
    var marks = [], seen = {}, empty = false;
    items.forEach(function (it) {
      var m = String(it.mark || "").trim();
      if (!m) { empty = true; return; }
      var k = m.toLowerCase();
      if (!seen[k]) { seen[k] = true; marks.push(m); }
    });
    if (empty) return "存在未设置标识的配置，禁止批量操作";
    if (marks.length > 1) return "勾选的配置标识不一致，禁止批量操作（需完全相同）：" + marks.join("、");
    return "";
  }

  function updateBeBatchButtons() {
    var selected = selectedBeBatchItems();
    var count = selected.length;
    var canEdit = hasPerm("be.edit");
    var warn = count ? beBatchMarkStatus(selected) : "";
    if (count && !canEdit) warn = "没有编辑权限";
    beBatchWarn(warn);
    var upload = document.getElementById("be-batch-upload");
    var clear = document.getElementById("be-batch-clear");
    if (upload) upload.disabled = beBatchRunning || count === 0 || !canEdit || !!warn;
    if (clear) clear.disabled = beBatchRunning || count === 0;
    var note = document.getElementById("be-batch-note");
    if (note) note.textContent = "共 " + beBatchItems.length + " 条" + (count ? "，已选 " + count + " 项" : "");
  }

  function syncBeBatchAll() {
    var all = document.getElementById("be-batch-all");
    if (!all) return;
    var total = beBatchItems.length;
    var count = 0;
    beBatchItems.forEach(function (it) {
      if (beBatchSelected[beBatchKey(it)]) count++;
    });
    all.checked = total > 0 && count === total;
    all.indeterminate = count > 0 && count < total;
  }

  function renderBeBatch(errors) {
    beBatchLastErrors = errors || [];
    var box = document.getElementById("be-batch-body");
    if (!box) return;
    if (beBatchLastErrors.length) {
      beBatchErrorsBox("未获取到配置的主机：\n" + beBatchLastErrors.map(function (e) {
        return (e.hostIp || e.machineId || "—") + "：" + (e.error || "读取失败");
      }).join("\n"));
    } else {
      beBatchErrorsBox("");
    }
    box.textContent = "";
    if (!beBatchItems.length) {
      box.appendChild(empty("没有匹配的配置"));
      updateBeBatchButtons();
      return;
    }
    var headCb = el("input", { type: "checkbox", id: "be-batch-all", "aria-label": "全选当前筛选结果" });
    headCb.addEventListener("change", function () {
      beBatchItems.forEach(function (it) {
        var key = beBatchKey(it);
        if (headCb.checked) beBatchSelected[key] = true;
        else delete beBatchSelected[key];
      });
      renderBeBatch(beBatchLastErrors);
    });
    var trs = beBatchItems.map(function (it) {
      var key = beBatchKey(it);
      var cb = el("input", { type: "checkbox", class: "batch-check", "aria-label": "选择 " + (it.mark || it.id) });
      cb.checked = !!beBatchSelected[key];
      cb.addEventListener("change", function () {
        if (cb.checked) beBatchSelected[key] = true;
        else delete beBatchSelected[key];
        updateBeBatchButtons();
        syncBeBatchAll();
      });
      var ip = el("td", null, [
        el("div", { class: "mono", text: it.hostIp || "—" }),
        el("div", { class: "chart-latest mono", text: it.machineId || "" })
      ]);
      var cells = [
        el("td", { class: "batch-check-cell" }, [cb]),
        ip,
        el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
        el("td", null, [el("span", { class: "mono", text: it.path })])
      ];
      if (beBatchMode === "file") {
        cells.push(el("td", null, [el("span", { class: "mono", text: it.fileName })]));
        cells.push(el("td", null, [el("span", { class: "mono", text: it.stopScript })]));
        cells.push(el("td", null, [el("span", { class: "mono", text: it.startScript })]));
      } else {
        cells.push(el("td", null, [el("span", { class: "mono", text: it.dir })]));
      }
      cells.push(el("td", { text: it.note || "—" }));
      cells.push(el("td", { text: fmtTime(it.updatedAt) }));
      return el("tr", null, cells);
    });
    var headers = [
      el("th", { scope: "col", class: "batch-check-cell" }, [headCb]),
      el("th", { scope: "col", text: "IP 地址" }),
      el("th", { scope: "col", text: "标识" }),
      el("th", { scope: "col", text: "目标路径" })
    ];
    if (beBatchMode === "file") {
      headers.push(el("th", { scope: "col", text: "文件名" }));
      headers.push(el("th", { scope: "col", text: "停进程脚本" }));
      headers.push(el("th", { scope: "col", text: "启动进程脚本" }));
    } else {
      headers.push(el("th", { scope: "col", text: "目录名" }));
    }
    headers.push(el("th", { scope: "col", text: "备注" }));
    headers.push(el("th", { scope: "col", text: "更新时间" }));
    var thead = el("thead", null, [el("tr", null, headers)]);
    box.appendChild(el("table", null, [thead, el("tbody", null, trs)]));
    updateBeBatchButtons();
    syncBeBatchAll();
  }

  function loadBeBatch(keepResult) {
    var box = document.getElementById("be-batch-body");
    if (!box) return;
    if (!keepResult) {
      beBatchResult("");
      beBatchWarn("");
      beBatchErrorsBox("");
    }
    beBatchSelected = {};
    beBatchItems = [];
    box.textContent = "加载中…";
    updateBeBatchButtons();
    var seq = ++beBatchReqSeq;
    getJSON(beBatchQueryURL()).then(function (data) {
      if (seq !== beBatchReqSeq) return;
      beBatchItems = (data && data.items) || [];
      renderBeBatch((data && data.errors) || []);
    }).catch(function (err) {
      if (seq !== beBatchReqSeq) return;
      box.textContent = "";
      box.appendChild(errorBox(err.message));
      beBatchItems = [];
      beBatchSelected = {};
      updateBeBatchButtons();
    });
  }

  function setBeBatchMode(mode) {
    mode = mode === "file" ? "file" : "dir";
    if (beBatchMode === mode) return;
    beBatchMode = mode;
    var box = document.getElementById("be-batch-mode");
    if (box) {
      Array.prototype.forEach.call(box.querySelectorAll("button[data-be-batch-mode]"), function (b) {
        b.classList.toggle("is-active", b.getAttribute("data-be-batch-mode") === beBatchMode);
      });
    }
    loadBeBatch(false);
  }

  function runBeBatchUpload() {
    if (beBatchRunning) return;
    if (!hasPerm("be.edit")) { beBatchResult("没有编辑权限"); return; }
    var targets = selectedBeBatchItems();
    if (!targets.length) { beBatchResult("请先勾选配置"); return; }
    var warn = beBatchMarkStatus(targets);
    if (warn) { beBatchWarn(warn); beBatchResult(warn); return; }
    var input = document.getElementById("be-batch-input");
    if (!input.files || !input.files.length) { beBatchResult("请先选择要上线的文件"); return; }
    var file = input.files[0];
    if (beBatchMode === "dir" && !/\.zip$/i.test(file.name)) { beBatchResult("目录上线只能上传 .zip 压缩包"); return; }
    var endpoint = beBatchBaseURL() + "/upload";
    beBatchRunning = true;
    updateBeBatchButtons();
    beBatchResult("正在批量上传并上线… 0 / " + targets.length);
    var chunks = [];
    for (var i = 0; i < targets.length; i += 5) chunks.push(targets.slice(i, i + 5));
    var results = [];
    var done = 0;
    function finish() {
      var ok = 0, fail = 0, skip = 0, lines = [];
      results.forEach(function (r) {
        var head = (r.hostIp || r.machineId || "—") + " / " + (r.mark || r.id || "—") + " / " + (r.path || "—") + (r.fileName ? "/" + r.fileName : (r.dir ? "/" + r.dir : ""));
        if (r.ok) {
          if (r.skipped) {
            skip++;
            lines.push("[跳过] " + head + (r.message ? "：" + r.message : ""));
          } else {
            ok++;
            var line = "[成功] " + head;
            if (r.backup) line += "；历史备份 " + r.backup;
            lines.push(line);
          }
        } else {
          fail++;
          lines.push("[失败] " + head + "：" + (r.error || "执行失败"));
        }
      });
      beBatchResult("批量上传完成：成功 " + ok + "，跳过 " + skip + "，失败 " + fail + "\n" + lines.join("\n"));
      beBatchRunning = false;
      updateBeBatchButtons();
      loadBeBatch(true);
    }
    function sendChunk(idx) {
      if (idx >= chunks.length) { finish(); return; }
      var q = "items=" + encodeURIComponent(JSON.stringify(chunks[idx].map(function (it) {
        return { machineId: it.machineId, id: it.id };
      }))) + "&zipName=" + encodeURIComponent(file.name);
      getJSON(endpoint + "?" + q, {
        method: "POST",
        headers: { "Accept": "application/json", "Content-Type": "application/octet-stream" },
        body: file
      }).then(function (res) {
        results = results.concat((res && res.results) || []);
        done += chunks[idx].length;
        beBatchResult("正在批量上传并上线… " + Math.min(done, targets.length) + " / " + targets.length);
        sendChunk(idx + 1);
      }).catch(function (err) {
        beBatchRunning = false;
        updateBeBatchButtons();
        beBatchResult("批量上传失败：" + err.message);
        loadBeBatch(true);
      });
    }
    sendChunk(0);
  }

  var processEditingId = null;
  var processBatchItems = [];
  var processBatchSelected = {};
  var processBatchLastErrors = [];
  var processBatchRunning = false;
  var processBatchReqSeq = 0;
  var processTab = "main";

  function processMachine() {
    var h = document.getElementById("processes-machine");
    return h ? h.value : "";
  }

  function processResult(msg) {
    var box = document.getElementById("process-result");
    if (box) box.textContent = msg || "";
  }

  function processBatchResult(msg) {
    var box = document.getElementById("process-batch-result");
    if (box) box.textContent = msg || "";
  }

  function processBatchErrors(msg) {
    var box = document.getElementById("process-batch-errors");
    if (box) box.textContent = msg || "";
  }

  function processBatchKey(it) {
    return String(it.machineId || "") + "\u0000" + String(it.id || "");
  }

  function applyProcessTab() {
    Array.prototype.forEach.call(
      document.querySelectorAll("#process-tabs button[data-process-tab]"),
      function (b) {
        var active = b.getAttribute("data-process-tab") === processTab;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
    );
    var main = document.getElementById("process-main");
    var batch = document.getElementById("process-batch");
    if (main) main.hidden = processTab !== "main";
    if (batch) batch.hidden = processTab !== "batch";
    setTopbarView("进程管理");
  }

  function loadProcesses() {
    var sel = document.getElementById("processes-machine");
    if (!sel) return;
    applyProcessTab();
    var prev = sel.value;
    getJSON("/console/api/machines").then(function (rows) {
      setMachineOptions("processes", rows, prev);
      if (processTab === "batch") {
        loadProcessBatch(false);
      } else {
        loadProcessesForMachine();
      }
    }).catch(function (err) {
      if (processTab === "batch") {
        processBatchErrors("读主机列表失败：" + err.message);
      } else {
        processResult("读主机列表失败：" + err.message);
      }
    });
  }

  function switchProcessTab(tab) {
    if (tab !== "batch") tab = "main";
    if (processTab === tab) return;
    processTab = tab;
    applyProcessTab();
    if (processTab === "batch") {
      loadProcessBatch(false);
    } else {
      loadProcessesForMachine();
    }
  }

  function refreshProcessTab() {
    if (processTab === "batch") {
      loadProcessBatch(false);
    } else {
      loadProcesses();
    }
  }
  function loadProcessesForMachine() {
    resetProcessConfigForm();
    ["process-mark", "process-path", "process-start-script", "process-stop-script", "process-note"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.value = "";
    });
    processResult("");
    if (!processMachine()) {
      var box = document.getElementById("process-config-body");
      if (box) box.textContent = "先选目标主机";
      var note = document.getElementById("process-config-note");
      if (note) note.textContent = "";
      return;
    }
    loadProcessConfigs();
  }

  function resetProcessConfigForm() {
    processEditingId = null;
    ["process-cfg-mark", "process-cfg-path", "process-cfg-start", "process-cfg-stop", "process-cfg-note"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.value = "";
    });
    var save = document.getElementById("process-cfg-save");
    if (save) save.textContent = "新增配置";
    var title = document.getElementById("process-cfg-modal-title");
    if (title) title.textContent = "新增配置";
    setFormModalResult("process-cfg-modal-result", "", false);
  }

  function openProcessConfigModal(it) {
    resetProcessConfigForm();
    if (it) {
      processEditingId = it.id;
      document.getElementById("process-cfg-mark").value = it.mark || "";
      document.getElementById("process-cfg-path").value = it.path || "";
      document.getElementById("process-cfg-start").value = it.startScript || "";
      document.getElementById("process-cfg-stop").value = it.stopScript || "";
      document.getElementById("process-cfg-note").value = it.note || "";
      var save = document.getElementById("process-cfg-save");
      if (save) save.textContent = "保存修改";
      var title = document.getElementById("process-cfg-modal-title");
      if (title) title.textContent = "编辑配置";
    }
    openFormModal("process-cfg-modal");
  }

  function loadProcessConfigs() {
    var box = document.getElementById("process-config-body");
    var note = document.getElementById("process-config-note");
    var machine = processMachine();
    if (!box) return;
    if (!machine) { box.textContent = "先选目标主机"; if (note) note.textContent = ""; return; }
    box.textContent = "加载中…";
    getJSON("/console/api/process/config?machineId=" + encodeURIComponent(machine)).then(function (data) {
      if (processMachine() !== machine) return;
      var items = (data && data.items) || [];
      if (note) note.textContent = "共 " + items.length + " 条（保存在目标主机 agent.json）";
      if (!items.length) {
        box.textContent = "";
        box.appendChild(empty("暂无配置，启动/停止成功后会自动加入"));
        return;
      }
      var trs = items.map(function (it) {
        var start = el("button", { type: "button", class: "btn-quiet", text: "启动", onclick: function () { runProcess("start", it); } });
        var stop = el("button", { type: "button", class: "btn-quiet", text: "停止", onclick: function () { runProcess("stop", it); } });
        var edit = el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: function () { openProcessConfigModal(it); } });
        var del = el("button", { type: "button", class: "btn-quiet", text: "删除", onclick: function () { deleteProcessConfig(it); } });
        return el("tr", null, [
          el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
          el("td", null, [el("span", { class: "mono", text: it.path })]),
          el("td", null, [el("span", { class: "mono", text: it.startScript })]),
          el("td", null, [el("span", { class: "mono", text: it.stopScript })]),
          el("td", { text: it.note || "—" }),
          el("td", { text: fmtTime(it.updatedAt) }),
          el("td", null, [el("div", { class: "actions" }, [start, stop, edit, del])])
        ]);
      });
      box.textContent = "";
      box.appendChild(table(["标识", "目录", "启动脚本", "停止脚本", "备注", "更新时间", "操作"], trs));
    }).catch(function (err) {
      box.textContent = "";
      box.appendChild(errorBox(err.message));
    });
  }

  function runProcess(action, cfg) {
    var machine = processMachine();
    if (!machine) { processResult("请先选目标主机"); return; }
    var mark = (cfg.mark || "").trim();
    if (!cfg.id && !mark) { processResult("请填标识"); return; }
    if (mark.length > 64) { processResult("标识不能超过 64 字"); return; }
    if (!cfg.path || !cfg.startScript || !cfg.stopScript) { processResult("请填目录、启动脚本、停止脚本"); return; }
    var label = action === "stop" ? "停止" : "启动";
    processResult("正在" + label + "…");
    var body = {
      machineId: machine, path: cfg.path, startScript: cfg.startScript,
      stopScript: cfg.stopScript, note: cfg.note || "", mark: mark
    };
    if (cfg.id) body.id = cfg.id;
    getJSON("/console/api/process/" + action, {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var out = res && res.output ? res.output : "";
      var msg = label + "成功";
      if (res && res.truncated) msg += "（输出已截断）";
      if (out) msg += "\n" + out;
      processResult(msg);
      if (res && res.config) {
        document.getElementById("process-mark").value = res.config.mark || "";
        document.getElementById("process-path").value = res.config.path || "";
        document.getElementById("process-start-script").value = res.config.startScript || "";
        document.getElementById("process-stop-script").value = res.config.stopScript || "";
        document.getElementById("process-note").value = res.config.note || "";
      }
      loadProcessConfigs();
    }).catch(function (err) {
      processResult(label + "失败：" + err.message);
    });
  }

  function runProcessFromForm(action) {
    var mark = document.getElementById("process-mark").value.trim();
    var path = document.getElementById("process-path").value.trim();
    var start = document.getElementById("process-start-script").value.trim();
    var stop = document.getElementById("process-stop-script").value.trim();
    if (!mark || !path || !start || !stop) {
      processResult("请填标识、目录、启动脚本、停止脚本");
      return;
    }
    runProcess(action, {
      path: path, startScript: start, stopScript: stop,
      note: document.getElementById("process-note").value.trim(), mark: mark
    });
  }

  function saveProcessConfig() {
    var machine = processMachine();
    if (!machine) { setFormModalResult("process-cfg-modal-result", "请先选目标主机", true); return; }
    var mark = document.getElementById("process-cfg-mark").value.trim();
    var path = document.getElementById("process-cfg-path").value.trim();
    var start = document.getElementById("process-cfg-start").value.trim();
    var stop = document.getElementById("process-cfg-stop").value.trim();
    var note = document.getElementById("process-cfg-note").value.trim();
    if (!mark || !path || !start || !stop) {
      setFormModalResult("process-cfg-modal-result", "请填标识、目录、启动脚本、停止脚本", true);
      return;
    }
    if (mark.length > 64) { setFormModalResult("process-cfg-modal-result", "标识不能超过 64 字", true); return; }
    var editing = !!processEditingId;
    var body = { machineId: machine, mark: mark, path: path, startScript: start, stopScript: stop, note: note };
    if (editing) body.id = processEditingId;
    getJSON("/console/api/process/config", {
      method: "POST",
      headers: { "Accept": "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      var it = res && res.item;
      resetProcessConfigForm();
      closeFormModal("process-cfg-modal");
      processResult((editing ? "已保存配置：" : "已新增配置：") + (it ? it.path : path));
      if (it) {
        document.getElementById("process-mark").value = it.mark || "";
        document.getElementById("process-path").value = it.path || "";
        document.getElementById("process-start-script").value = it.startScript || "";
        document.getElementById("process-stop-script").value = it.stopScript || "";
        document.getElementById("process-note").value = it.note || "";
      }
      loadProcessConfigs();
    }).catch(function (err) {
      setFormModalResult("process-cfg-modal-result", "保存配置失败：" + err.message, true);
    });
  }

  function deleteProcessConfig(it) {
    var machine = processMachine();
    if (!machine) return;
    if (!window.confirm("删除配置 " + (it.mark ? it.mark + "（" + it.path + "）" : it.path) + "？")) return;
    getJSON("/console/api/process/config?machineId=" + encodeURIComponent(machine) + "&id=" + encodeURIComponent(it.id), { method: "DELETE" }).then(function () {
      processResult("已删除配置：" + it.path);
      loadProcessConfigs();
    }).catch(function (err) {
      processResult("删除配置失败：" + err.message);
    });
  }

  function updateProcessBatchButtons() {
    var count = 0;
    processBatchItems.forEach(function (it) {
      if (processBatchSelected[processBatchKey(it)]) count++;
    });
    var canEdit = hasPerm("processes.edit");
    var start = document.getElementById("process-batch-start");
    var stop = document.getElementById("process-batch-stop");
    var clear = document.getElementById("process-batch-clear");
    var disabled = processBatchRunning || count === 0 || !canEdit;
    if (start) start.disabled = disabled;
    if (stop) stop.disabled = disabled;
    if (clear) clear.disabled = processBatchRunning || count === 0;
    var note = document.getElementById("process-batch-note");
    if (note) note.textContent = "共 " + processBatchItems.length + " 条" + (count ? "，已选 " + count + " 项" : "");
  }

  function syncProcessBatchAll() {
    var all = document.getElementById("process-batch-all");
    if (!all) return;
    var total = processBatchItems.length;
    var count = 0;
    processBatchItems.forEach(function (it) {
      if (processBatchSelected[processBatchKey(it)]) count++;
    });
    all.checked = total > 0 && count === total;
    all.indeterminate = count > 0 && count < total;
  }

  function processBatchQueryURL() {
    var parts = [];
    [["ip", "process-batch-ip"], ["path", "process-batch-path"], ["mark", "process-batch-mark"]].forEach(function (pair) {
      var n = document.getElementById(pair[1]);
      var v = n ? n.value.trim() : "";
      if (v) parts.push(pair[0] + "=" + encodeURIComponent(v));
    });
    return "/console/api/process/batch/configs" + (parts.length ? "?" + parts.join("&") : "");
  }

  function renderProcessBatch(errors) {
    processBatchLastErrors = errors || [];
    var box = document.getElementById("process-batch-body");
    if (!box) return;
    if (processBatchLastErrors.length) {
      processBatchErrors("未获取到配置的主机：\n" + processBatchLastErrors.map(function (e) {
        return (e.hostIp || e.machineId || "—") + "：" + (e.error || "读取失败");
      }).join("\n"));
    } else {
      processBatchErrors("");
    }
    box.textContent = "";
    if (!processBatchItems.length) {
      box.appendChild(empty("没有匹配的配置"));
      updateProcessBatchButtons();
      return;
    }
    var headCb = el("input", { type: "checkbox", id: "process-batch-all", "aria-label": "全选当前筛选结果" });
    headCb.addEventListener("change", function () {
      processBatchItems.forEach(function (it) {
        var key = processBatchKey(it);
        if (headCb.checked) processBatchSelected[key] = true;
        else delete processBatchSelected[key];
      });
      renderProcessBatch(processBatchLastErrors);
    });
    var trs = processBatchItems.map(function (it) {
      var key = processBatchKey(it);
      var cb = el("input", { type: "checkbox", class: "batch-check", "aria-label": "选择 " + (it.mark || it.id) });
      cb.checked = !!processBatchSelected[key];
      cb.addEventListener("change", function () {
        if (cb.checked) processBatchSelected[key] = true;
        else delete processBatchSelected[key];
        updateProcessBatchButtons();
        syncProcessBatchAll();
      });
      var ip = el("td", null, [
        el("div", { class: "mono", text: it.hostIp || "—" }),
        el("div", { class: "chart-latest mono", text: it.machineId || "" })
      ]);
      return el("tr", null, [
        el("td", { class: "batch-check-cell" }, [cb]),
        ip,
        el("td", null, [el("span", { class: "mono", text: it.mark || "—" })]),
        el("td", null, [el("span", { class: "mono", text: it.path })]),
        el("td", null, [el("span", { class: "mono", text: it.startScript })]),
        el("td", null, [el("span", { class: "mono", text: it.stopScript })]),
        el("td", { text: it.note || "—" }),
        el("td", { text: fmtTime(it.updatedAt) })
      ]);
    });
    var thead = el("thead", null, [el("tr", null, [
      el("th", { scope: "col", class: "batch-check-cell" }, [headCb]),
      el("th", { scope: "col", text: "IP 地址" }),
      el("th", { scope: "col", text: "标识" }),
      el("th", { scope: "col", text: "目录" }),
      el("th", { scope: "col", text: "启动脚本" }),
      el("th", { scope: "col", text: "停止脚本" }),
      el("th", { scope: "col", text: "备注" }),
      el("th", { scope: "col", text: "更新时间" })
    ])]);
    box.appendChild(el("table", null, [thead, el("tbody", null, trs)]));
    updateProcessBatchButtons();
    syncProcessBatchAll();
  }

  function loadProcessBatch(keepResult) {
    var box = document.getElementById("process-batch-body");
    if (!box) return;
    if (!keepResult) {
      processBatchResult("");
      processBatchErrors("");
    }
    processBatchSelected = {};
    processBatchItems = [];
    box.textContent = "加载中…";
    updateProcessBatchButtons();
    var seq = ++processBatchReqSeq;
    getJSON(processBatchQueryURL()).then(function (data) {
      if (seq !== processBatchReqSeq) return;
      processBatchItems = (data && data.items) || [];
      renderProcessBatch((data && data.errors) || []);
    }).catch(function (err) {
      if (seq !== processBatchReqSeq) return;
      box.textContent = "";
      box.appendChild(errorBox(err.message));
      processBatchItems = [];
      processBatchSelected = {};
      updateProcessBatchButtons();
    });
  }

  function selectedProcessBatchItems() {
    return processBatchItems.filter(function (it) {
      return !!processBatchSelected[processBatchKey(it)];
    });
  }

  function runProcessBatch(action) {
    if (processBatchRunning) return;
    if (!hasPerm("processes.edit")) { processBatchResult("没有编辑权限"); return; }
    var targets = selectedProcessBatchItems();
    if (!targets.length) { processBatchResult("请先勾选配置"); return; }
    var label = action === "stop" ? "停止" : "启动";
    if (!window.confirm("确认批量" + label + "选中的 " + targets.length + " 项配置？")) return;
    processBatchRunning = true;
    updateProcessBatchButtons();
    processBatchResult("正在批量" + label + "… 0 / " + targets.length);
    var chunks = [];
    for (var i = 0; i < targets.length; i += 10) chunks.push(targets.slice(i, i + 10));
    var results = [];
    var done = 0;
    function finish() {
      var okCount = 0;
      var failCount = 0;
      var lines = [];
      results.forEach(function (r) {
        var head = (r.hostIp || r.machineId || "—") + " / " + (r.mark || r.id || "—") + " / " + (r.path || "—");
        if (r.ok) {
          okCount++;
          var line = "[成功] " + head;
          if (r.truncated) line += "（输出已截断）";
          if (r.output) line += "\n" + r.output;
          lines.push(line);
        } else {
          failCount++;
          var fail = "[失败] " + head + "：" + (r.error || "执行失败");
          if (r.output) fail += "\n" + r.output;
          lines.push(fail);
        }
      });
      processBatchResult("批量" + label + "完成：成功 " + okCount + " 项，失败 " + failCount + " 项" + (lines.length ? "\n" + lines.join("\n") : ""));
      processBatchRunning = false;
      loadProcessBatch(true);
    }
    function runChunk(idx) {
      if (idx >= chunks.length) { finish(); return; }
      var chunk = chunks[idx];
      var items = chunk.map(function (it) { return { machineId: it.machineId, id: it.id }; });
      getJSON("/console/api/process/batch/" + action, {
        method: "POST",
        headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ items: items })
      }).then(function (res) {
        results = results.concat((res && res.results) || []);
        done += chunk.length;
        processBatchResult("正在批量" + label + "… " + done + " / " + targets.length);
        runChunk(idx + 1);
      }).catch(function (err) {
        chunk.forEach(function (it) {
          results.push({
            machineId: it.machineId, hostIp: it.hostIp, id: it.id, mark: it.mark, path: it.path,
            ok: false, error: err.message
          });
        });
        done += chunk.length;
        processBatchResult("正在批量" + label + "… " + done + " / " + targets.length);
        runChunk(idx + 1);
      });
    }
    runChunk(0);
  }
  function setTopbarView(text) {
    var node = document.getElementById("topbar-view");
    if (node) node.textContent = text || "";
  }

  function show(view) {
    resetDiskUsage();
    resetProcessAnalysis();
    if (me.mustChangePassword && view !== "profile") view = "profile";
    if (views.indexOf(view) === -1) view = "approvals";
    current = view;
    views.forEach(function (v) {
      var section = document.getElementById("view-" + v);
      if (section) section.hidden = v !== view;
    });
    var detail = document.getElementById("view-machine");
    if (detail) detail.hidden = true;
    document.querySelectorAll(".nav-item").forEach(function (a) {
      if (a.getAttribute("data-view") === view) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    var label = "";
    MENUS.forEach(function (m) { if (m.key === view) label = m.label; });
    if (!label && view === "profile") label = "个人中心";
    if (!label && view === "accounts") label = "账号管理";
    if (!label && view === "roles") label = "角色管理";
    if (!label && view === "deploy") label = "客户端部署";
    setTopbarView(label);
    if (loaders[view]) loaders[view]();
  }

  var deployMeta = null;
  var deployArch = "";

  function setDeployResult(msg) {
    var node = document.getElementById("deploy-result");
    if (node) node.textContent = msg || "";
  }

  function updateDeployButton() {
    var btn = document.getElementById("deploy-download");
    if (!btn) return;
    btn.disabled = !(deployMeta && deployMeta.tlsEnabled && deployArch);
  }

  function loadDeploy() {
    setDeployResult("");
    getJSON("/console/api/deploy/meta").then(function (meta) {
      deployMeta = meta || {};
      renderDeploy(deployMeta);
    }).catch(function (err) {
      deployMeta = null;
      deployArch = "";
      setDeployResult("加载失败：" + err.message);
      setBody("deploy-interfaces", errorBox(err.message));
      var archBox = document.getElementById("deploy-archs");
      if (archBox) archBox.textContent = "";
      updateDeployButton();
    });
  }

  function renderDeploy(meta) {
    var ver = document.getElementById("deploy-version");
    var port = document.getElementById("deploy-port");
    var eff = document.getElementById("deploy-effective-url");
    var warn = document.getElementById("deploy-tls-warning");
    var pub = document.getElementById("deploy-public-note");
    if (ver) ver.textContent = meta.version || "—";
    if (port) port.textContent = meta.port || "—";
    if (eff) eff.textContent = meta.effectiveUrl || "—";
    if (warn) warn.hidden = !!meta.tlsEnabled;
    if (pub) pub.hidden = !meta.publicUrl;
    var disabled = !!meta.publicUrl;
    var ifaces = meta.interfaces || [];
    if (!ifaces.length) {
      setBody("deploy-interfaces", empty("没有找到可用的 IPv4 网卡"));
    } else {
      var rows = ifaces.map(function (it, idx) {
        var radio = el("input", { type: "radio", name: "deploy-ip", value: it.ip });
        if (idx === 0) radio.checked = true;
        if (disabled) {
          radio.disabled = true;
        } else {
          radio.addEventListener("change", function () {
            if (radio.checked && eff) eff.textContent = "https://" + it.ip + ":" + (meta.port || "");
          });
        }
        return el("tr", null, [it.name, it.ip, radio]);
      });
      setBody("deploy-interfaces", panel(table(["网卡", "IP", disabled ? "选择（仅展示）" : "选择"], rows)));
    }
    var archBox = document.getElementById("deploy-archs");
    if (archBox) {
      archBox.textContent = "";
      deployArch = "";
      var archs = meta.archs || [];
      var any = false;
      archs.forEach(function (a) {
        var label = a.arch === "amd64" ? "amd64（x86_64）" : "arm64（aarch64）";
        if (!a.available) label += " · 未安装";
        var b = el("button", { type: "button", class: "btn-quiet", text: label });
        b.setAttribute("data-arch", a.arch);
        b.disabled = !a.available;
        if (!a.available) b.title = "需先在 CP 上执行 make packages 生成 packages/pawd-linux-" + a.arch;
        if (a.available && !deployArch) {
          deployArch = a.arch;
          b.classList.add("is-active");
          any = true;
        }
        b.addEventListener("click", function () {
          if (!a.available) return;
          deployArch = a.arch;
          Array.prototype.forEach.call(archBox.querySelectorAll("button"), function (x) {
            x.classList.toggle("is-active", x === b);
          });
          updateDeployButton();
        });
        archBox.appendChild(b);
      });
      if (!any) {
        archBox.appendChild(el("span", { class: "run-result", text: "没有可用的 pawd 包，请先执行 make packages" }));
      }
    }
    updateDeployButton();
  }

  function downloadDeployPackage() {
    if (!deployMeta || !deployMeta.tlsEnabled || !deployArch) return;
    var ip = "";
    var checked = document.querySelector('#deploy-interfaces input[name="deploy-ip"]:checked');
    if (checked) ip = checked.value;
    var midEl = document.getElementById("deploy-machine-id");
    var mid = midEl ? midEl.value.trim() : "";
    var sysdEl = document.getElementById("deploy-systemd");
    var useSystemd = !!(sysdEl && sysdEl.checked);
    var btn = document.getElementById("deploy-download");
    if (btn) btn.disabled = true;
    setDeployResult("正在生成安装包…");
    fetch("/console/api/deploy/package", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ arch: deployArch, ip: ip, machineId: mid, useSystemd: useSystemd })
    }).then(function (res) {
      if (!res.ok) {
        return res.text().then(function (t) {
          var msg = t || ("HTTP " + res.status);
          try { var j = JSON.parse(t); if (j && j.error) msg = j.error; } catch (e) {}
          throw new Error(msg);
        });
      }
      var cd = res.headers.get("Content-Disposition") || "";
      var m = /filename="([^"]+)"/.exec(cd);
      var name = m ? m[1] : ("paw-agent-linux-" + deployArch + ".tar.gz");
      return res.blob().then(function (blob) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        setDeployResult("已生成并开始下载 " + name);
      });
    }).catch(function (err) {
      setDeployResult("生成失败：" + err.message);
    }).then(function () {
      updateDeployButton();
    });
  }

  var EYE_ICON = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF_ICON = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 19c-7 0-11-7-11-7a21.8 21.8 0 0 1 5.06-5.94"/><path d="M9.9 4.24A10.1 10.1 0 0 1 12 4c7 0 11 7 11 7a21.8 21.8 0 0 1-3.17 4.19"/><path d="M14.12 14.12A3 3 0 0 1 9.88 9.88"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

  function initPasswordToggles() {
    var inputs = document.querySelectorAll('input[type="password"]');
    for (var i = 0; i < inputs.length; i++) {
      (function (input) {
        if (input.parentElement && input.parentElement.classList.contains("pw-wrap")) return;
        var wrap = document.createElement("span");
        wrap.className = "pw-wrap";
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(input);
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "pw-toggle";
        btn.setAttribute("aria-label", "显示密码");
        btn.setAttribute("aria-pressed", "false");
        btn.title = "显示密码";
        btn.innerHTML = EYE_ICON;
        btn.addEventListener("click", function () {
          var show = input.type === "password";
          input.type = show ? "text" : "password";
          btn.setAttribute("aria-pressed", show ? "true" : "false");
          btn.setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
          btn.title = show ? "隐藏密码" : "显示密码";
          btn.innerHTML = show ? EYE_OFF_ICON : EYE_ICON;
        });
        wrap.appendChild(btn);
      })(inputs[i]);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initPasswordToggles();
    document.querySelectorAll(".nav-item").forEach(function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var view = a.getAttribute("data-view");
        if (location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
        show(view);
      });
    });
    ["approvals", "machines", "deploy", "events", "scripts", "fe", "be", "container", "db", "files", "tokens", "profile", "accounts", "roles"].forEach(function (v) {
      var btn = document.getElementById(v + "-refresh");
      if (btn) btn.addEventListener("click", function () { loaders[v](); });
    });
    var deployDl = document.getElementById("deploy-download");
    if (deployDl) deployDl.addEventListener("click", downloadDeployPackage);
    initDialectCombo();
    function bindQueryForm(formId, resetId, inputIds, loader) {
      var form = document.getElementById(formId);
      if (!form) return;
      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        loader();
      });
      var reset = document.getElementById(resetId);
      if (reset) reset.addEventListener("click", function () {
        inputIds.forEach(function (id) {
          var node = document.getElementById(id);
          if (node) node.value = "";
        });
        loader();
      });
    }
    bindQueryForm("approvals-query", "approvals-q-reset", ["approvals-q-ip", "approvals-q-from", "approvals-q-to"], loadApprovals);
    bindQueryForm("machines-query", "machines-q-reset", ["machines-q-ip"], loadMachines);
    bindQueryForm("events-query", "events-q-reset", ["events-q-ip", "events-q-from", "events-q-to"], loadEvents);
    bindQueryForm("container-hosts-query", "container-hosts-q-reset", ["container-hosts-q-ip"], loadContainerHosts);
    bindQueryForm("db-sources-query", "db-sources-q-reset", ["db-sources-q-address", "db-sources-q-dialect"], loadDbSources);
    var onlyResults = document.getElementById("events-only-results");
    if (onlyResults) {
      onlyResults.addEventListener("change", function () {
        eventsOnlyResults = !!onlyResults.checked;
        loadEvents();
      });
    }
    var containerTabs = document.getElementById("container-tabs");
    if (containerTabs) {
      containerTabs.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest("button[data-container-tab]") : null;
        if (!btn) return;
        containerTab = btn.getAttribute("data-container-tab");
        containerSelected = "";
        loadContainer();
      });
    }
    var dockerRun = document.getElementById("container-docker-run");
    if (dockerRun) dockerRun.addEventListener("click", function () { runContainerQuery("docker"); });
    var k8sRun = document.getElementById("container-k8s-run");
    if (k8sRun) k8sRun.addEventListener("click", function () { runContainerQuery("k8s"); });
    var dbTabs = document.getElementById("db-tabs");
    if (dbTabs) {
      dbTabs.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest("button[data-db-tab]") : null;
        if (!btn) return;
        dbTab = btn.getAttribute("data-db-tab");
        loadDb();
      });
    }
    var dbSave = document.getElementById("db-cfg-save");
    if (dbSave) dbSave.addEventListener("click", saveDbSource);
    var dbAdd = document.getElementById("db-cfg-add");
    if (dbAdd) dbAdd.addEventListener("click", function () { resetDbForm(); openFormModal("db-cfg-modal"); });
    var dbCancel = document.getElementById("db-cfg-cancel");
    if (dbCancel) dbCancel.addEventListener("click", function () { resetDbForm(); closeFormModal("db-cfg-modal"); });
    var dbModalClose = document.getElementById("db-cfg-modal-close");
    if (dbModalClose) dbModalClose.addEventListener("click", function () { resetDbForm(); closeFormModal("db-cfg-modal"); });
    var dbModal = document.getElementById("db-cfg-modal");
    if (dbModal) dbModal.addEventListener("click", function (e) { if (e.target === dbModal) { resetDbForm(); closeFormModal("db-cfg-modal"); } });
    var dbDialect = document.getElementById("db-cfg-dialect");
    if (dbDialect) dbDialect.addEventListener("change", function () {
      if (!dbEditId) document.getElementById("db-cfg-port").value = dbDefaultPort(dbDialect.value);
    });
    var dbRun = document.getElementById("db-query-run");
    if (dbRun) dbRun.addEventListener("click", function () { runDbQuery(false); });
    var dbExplain = document.getElementById("db-query-explain");
    if (dbExplain) dbExplain.addEventListener("click", function () { runDbQuery(true); });
    var hostInput = document.getElementById("scripts-q-host");
    if (hostInput) {
      hostInput.addEventListener("focus", openHostMenu);
      hostInput.addEventListener("input", openHostMenu);
      hostInput.addEventListener("keydown", function (ev) {
        var menu = document.getElementById("scripts-host-menu");
        var items = menu ? Array.prototype.slice.call(menu.querySelectorAll(".combo-item")) : [];
        var idx = items.findIndex(function (b) { return b.classList.contains("is-active"); });
        if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
          ev.preventDefault();
          if (!items.length) return;
          var next = ev.key === "ArrowDown"
            ? (idx + 1) % items.length
            : (idx <= 0 ? items.length - 1 : idx - 1);
          items.forEach(function (b, i) { b.classList.toggle("is-active", i === next); });
          items[next].scrollIntoView({ block: "nearest" });
        } else if (ev.key === "Enter" && idx >= 0) {
          ev.preventDefault();
          items[idx].click();
        } else if (ev.key === "Escape") {
          closeHostMenu();
        }
      });
      document.addEventListener("click", function (ev) {
        var combo = hostInput.closest(".combo");
        if (combo && !combo.contains(ev.target)) closeHostMenu();
      });
    }
    var qf = document.getElementById("scripts-query");
    if (qf) {
      qf.addEventListener("submit", function (ev) {
        ev.preventDefault();
        scriptQuery.name = document.getElementById("scripts-q-name").value.trim();
        scriptQuery.host = document.getElementById("scripts-q-host").value.trim();
        loadScripts();
      });
      document.getElementById("scripts-q-reset").addEventListener("click", function () {
        document.getElementById("scripts-q-name").value = "";
        document.getElementById("scripts-q-host").value = "";
        scriptQuery = { name: "", host: "" };
        loadScripts();
      });
    }
    var filesForm = document.getElementById("files-form");
    if (filesForm) filesForm.addEventListener("submit", function (ev) { ev.preventDefault(); });
    var filesUpload = document.getElementById("files-upload");
    if (filesUpload) filesUpload.addEventListener("click", uploadFile);
    var filesDownload = document.getElementById("files-download");
    if (filesDownload) filesDownload.addEventListener("click", downloadFile);
    var filesBackupsBtn = document.getElementById("files-backups-btn");
    if (filesBackupsBtn) filesBackupsBtn.addEventListener("click", loadFileBackups);
    var filesMachine = document.getElementById("files-machine");
    if (filesMachine) filesMachine.addEventListener("change", loadFileSettings);
    var feMachineSel = document.getElementById("fe-machine");
    if (feMachineSel) feMachineSel.addEventListener("change", loadFeForMachine);
    var feTabs = document.getElementById("fe-tabs");
    if (feTabs) feTabs.addEventListener("click", function (ev) {
      var btn = ev.target.closest ? ev.target.closest("button[data-fe-tab]") : null;
      if (btn) switchFeTab(btn.getAttribute("data-fe-tab"));
    });
    var feRefresh = document.getElementById("fe-refresh");
    if (feRefresh) feRefresh.addEventListener("click", refreshFeTab);
    var feBatchQuery = document.getElementById("fe-batch-query");
    if (feBatchQuery) feBatchQuery.addEventListener("submit", function (e) { e.preventDefault(); loadFeBatch(false); });
    var feBatchReset = document.getElementById("fe-batch-reset");
    if (feBatchReset) feBatchReset.addEventListener("click", function () {
      ["fe-batch-ip", "fe-batch-path", "fe-batch-mark"].forEach(function (id) {
        var n = document.getElementById(id);
        if (n) n.value = "";
      });
      loadFeBatch(false);
    });
    var feBatchClear = document.getElementById("fe-batch-clear");
    if (feBatchClear) feBatchClear.addEventListener("click", function () {
      feBatchSelected = {};
      renderFeBatch(feBatchLastErrors);
    });
    var feBatchUpload = document.getElementById("fe-batch-upload");
    if (feBatchUpload) feBatchUpload.addEventListener("click", runFeBatchUpload);
    var feCfgSave = document.getElementById("fe-cfg-save");
    if (feCfgSave) feCfgSave.addEventListener("click", saveFeConfig);
    var feCfgAdd = document.getElementById("fe-cfg-add");
    if (feCfgAdd) feCfgAdd.addEventListener("click", function () { resetFeConfigForm(); openFormModal("fe-cfg-modal"); });
    var feCfgCancel = document.getElementById("fe-cfg-cancel");
    if (feCfgCancel) feCfgCancel.addEventListener("click", function () { resetFeConfigForm(); closeFormModal("fe-cfg-modal"); });
    var feCfgModalClose = document.getElementById("fe-cfg-modal-close");
    if (feCfgModalClose) feCfgModalClose.addEventListener("click", function () { resetFeConfigForm(); closeFormModal("fe-cfg-modal"); });
    var feCfgModal = document.getElementById("fe-cfg-modal");
    if (feCfgModal) feCfgModal.addEventListener("click", function (e) { if (e.target === feCfgModal) { resetFeConfigForm(); closeFormModal("fe-cfg-modal"); } });
    var feUploadBtn = document.getElementById("fe-upload");
    if (feUploadBtn) feUploadBtn.addEventListener("click", uploadFe);
    var feStateBtn = document.getElementById("fe-state-btn");
    if (feStateBtn) feStateBtn.addEventListener("click", loadFeState);
    var feKeepSave = document.getElementById("fe-keep-save");
    if (feKeepSave) feKeepSave.addEventListener("click", saveFeKeep);
    var fePathInput = document.getElementById("fe-path");
    if (fePathInput) fePathInput.addEventListener("change", loadFeState);
    var feDirInput = document.getElementById("fe-dir");
    if (feDirInput) feDirInput.addEventListener("change", loadFeState);
    var beMachineSel = document.getElementById("be-machine");
    if (beMachineSel) beMachineSel.addEventListener("change", loadBeForMachine);
    var beTabs = document.getElementById("be-tabs");
    if (beTabs) beTabs.addEventListener("click", function (ev) {
      var btn = ev.target.closest ? ev.target.closest("button[data-be-tab]") : null;
      if (btn) switchBeTab(btn.getAttribute("data-be-tab"));
    });
    var beRefresh = document.getElementById("be-refresh");
    if (beRefresh) beRefresh.addEventListener("click", refreshBeTab);
    var beBatchModeBox = document.getElementById("be-batch-mode");
    if (beBatchModeBox) {
      beBatchModeBox.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest("button[data-be-batch-mode]") : null;
        if (btn) setBeBatchMode(btn.getAttribute("data-be-batch-mode"));
      });
    }
    var beBatchQuery = document.getElementById("be-batch-query");
    if (beBatchQuery) beBatchQuery.addEventListener("submit", function (e) { e.preventDefault(); loadBeBatch(false); });
    var beBatchReset = document.getElementById("be-batch-reset");
    if (beBatchReset) beBatchReset.addEventListener("click", function () {
      ["be-batch-ip", "be-batch-path", "be-batch-mark"].forEach(function (id) {
        var n = document.getElementById(id);
        if (n) n.value = "";
      });
      loadBeBatch(false);
    });
    var beBatchClear = document.getElementById("be-batch-clear");
    if (beBatchClear) beBatchClear.addEventListener("click", function () {
      beBatchSelected = {};
      renderBeBatch(beBatchLastErrors);
    });
    var beBatchUpload = document.getElementById("be-batch-upload");
    if (beBatchUpload) beBatchUpload.addEventListener("click", runBeBatchUpload);
    var beModeBox = document.getElementById("be-mode");
    if (beModeBox) {
      beModeBox.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest("button[data-mode]") : null;
        if (btn) setBeMode(btn.getAttribute("data-mode"));
      });
    }
    var beDirCfgSave = document.getElementById("be-dir-cfg-save");
    if (beDirCfgSave) beDirCfgSave.addEventListener("click", saveBeDirConfig);
    var beDirCfgAdd = document.getElementById("be-dir-cfg-add");
    if (beDirCfgAdd) beDirCfgAdd.addEventListener("click", function () { resetBeDirConfigForm(); openFormModal("be-dir-cfg-modal"); });
    var beDirCfgCancel = document.getElementById("be-dir-cfg-cancel");
    if (beDirCfgCancel) beDirCfgCancel.addEventListener("click", function () { resetBeDirConfigForm(); closeFormModal("be-dir-cfg-modal"); });
    var beDirCfgModalClose = document.getElementById("be-dir-cfg-modal-close");
    if (beDirCfgModalClose) beDirCfgModalClose.addEventListener("click", function () { resetBeDirConfigForm(); closeFormModal("be-dir-cfg-modal"); });
    var beDirCfgModal = document.getElementById("be-dir-cfg-modal");
    if (beDirCfgModal) beDirCfgModal.addEventListener("click", function (e) { if (e.target === beDirCfgModal) { resetBeDirConfigForm(); closeFormModal("be-dir-cfg-modal"); } });
    var beDirUploadBtn = document.getElementById("be-dir-upload");
    if (beDirUploadBtn) beDirUploadBtn.addEventListener("click", uploadBeDir);
    var beDirStateBtn = document.getElementById("be-dir-state-btn");
    if (beDirStateBtn) beDirStateBtn.addEventListener("click", loadBeDirState);
    var beDirKeepSave = document.getElementById("be-dir-keep-save");
    if (beDirKeepSave) beDirKeepSave.addEventListener("click", saveBeDirKeep);
    ["be-dir-path", "be-dir-dir"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.addEventListener("change", loadBeDirState);
    });
    var beFileCfgSave = document.getElementById("be-file-cfg-save");
    if (beFileCfgSave) beFileCfgSave.addEventListener("click", saveBeFileConfig);
    var beFileCfgAdd = document.getElementById("be-file-cfg-add");
    if (beFileCfgAdd) beFileCfgAdd.addEventListener("click", function () { resetBeFileConfigForm(); openFormModal("be-file-cfg-modal"); });
    var beFileCfgCancel = document.getElementById("be-file-cfg-cancel");
    if (beFileCfgCancel) beFileCfgCancel.addEventListener("click", function () { resetBeFileConfigForm(); closeFormModal("be-file-cfg-modal"); });
    var beFileCfgModalClose = document.getElementById("be-file-cfg-modal-close");
    if (beFileCfgModalClose) beFileCfgModalClose.addEventListener("click", function () { resetBeFileConfigForm(); closeFormModal("be-file-cfg-modal"); });
    var beFileCfgModal = document.getElementById("be-file-cfg-modal");
    if (beFileCfgModal) beFileCfgModal.addEventListener("click", function (e) { if (e.target === beFileCfgModal) { resetBeFileConfigForm(); closeFormModal("be-file-cfg-modal"); } });
    var beFileUploadBtn = document.getElementById("be-file-upload");
    if (beFileUploadBtn) beFileUploadBtn.addEventListener("click", uploadBeFile);
    var beFileStateBtn = document.getElementById("be-file-state-btn");
    if (beFileStateBtn) beFileStateBtn.addEventListener("click", loadBeFileState);
    var beFileKeepSave = document.getElementById("be-file-keep-save");
    if (beFileKeepSave) beFileKeepSave.addEventListener("click", saveBeFileKeep);
    ["be-file-path", "be-file-name", "be-file-stop", "be-file-start"].forEach(function (id) {
      var n = document.getElementById(id);
      if (n) n.addEventListener("change", loadBeFileState);
    });
    var diskUsageBtn = document.getElementById("machine-disk-usage-btn");
    if (diskUsageBtn) diskUsageBtn.addEventListener("click", startDiskUsage);
    var procScanBtn = document.getElementById("machine-processes-btn");
    if (procScanBtn) procScanBtn.addEventListener("click", startProcessAnalysis);
    var diskUsageMountSelect = document.getElementById("machine-disk-usage-mount");
    if (diskUsageMountSelect) diskUsageMountSelect.addEventListener("change", onDiskUsageMountChange);
    var rangeBox = document.getElementById("machine-range");
    if (rangeBox) {
      rangeBox.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest("button[data-range]") : null;
        if (!btn) return;
        machineRange = btn.getAttribute("data-range");
        Array.prototype.forEach.call(rangeBox.querySelectorAll("button"), function (b) {
          b.classList.toggle("is-active", b === btn);
        });
        if (machineId) loadMachineDetail();
      });
    }
    window.addEventListener("hashchange", route);
    route();
  });

  // ── 主机详情 ──────────────────────────────

  // route 按 hash 分发：#machine/<id> 进详情，其余走五个主视图。
  function route() {
    var h = (location.hash || "").replace(/^#/, "");
    if (h.indexOf("machine/") === 0) {
      var id = decodeURIComponent(h.slice("machine/".length));
      if (id) { showMachine(id); return; }
    }
    show(views.indexOf(h) !== -1 ? h : "approvals");
  }

  function showMachine(id) {
    resetDiskUsage();
    resetProcessAnalysis();
    machineId = id;
    views.forEach(function (v) {
      var section = document.getElementById("view-" + v);
      if (section) section.hidden = true;
    });
    Array.prototype.forEach.call(document.querySelectorAll(".nav-item"), function (a) {
      a.removeAttribute("aria-current");
    });
    document.getElementById("view-machine").hidden = false;
    document.getElementById("h-machine").textContent = "主机详情 · " + id;
    setTopbarView("主机详情");
    loadMachineDetail();
  }

  // 详情页默认画哪些曲线：顺序即展示顺序。cpu.count 这类常量不画。
  var CHART_METRICS = [
    { metric: "cpu.usage", title: "CPU 使用率" },
    { metric: "mem.used_pct", title: "内存使用率" },
    { metric: "load1", title: "1 分钟负载" },
    { metric: "swap.used_pct", title: "Swap 使用率" }
  ];

  function loadMachineDetail() {
    var infoBox = document.getElementById("machine-info");
    var chartsBox = document.getElementById("machine-charts");
    var reqId = machineId;
    infoBox.textContent = "加载中…";
    chartsBox.textContent = "加载中…";
    getJSON("/console/api/machines/" + encodeURIComponent(machineId) + "?range=" + machineRange)
      .then(function (d) {
        if (reqId !== machineId) return;
        var m = d.machine || {};
        document.getElementById("h-machine").textContent = "主机详情 · " + (m.hostIp || m.id || machineId);
        renderMachineInfo(infoBox, m);
        renderCharts(chartsBox, d.series || []);
        updateDiskUsageButton(m);
        updateProcessButton(m);
      })
      .catch(function (err) {
        infoBox.textContent = "";
        infoBox.appendChild(errorBox(err.message));
        chartsBox.textContent = "";
      });
    loadMachineDisk(machineId);
  }

  // loadMachineDisk 取节点上的实时 df。磁盘是慢变量，看曲线不如看现在剩多少，
  // 所以它不进历史曲线，单独一张表。
  function loadMachineDisk(id) {
    var box = document.getElementById("machine-disk");
    var note = document.getElementById("machine-disk-note");
    box.textContent = "加载中…";
    note.textContent = "";
    getJSON("/console/api/machines/" + encodeURIComponent(id) + "/disk")
      .then(function (d) {
        if (id !== machineId) return;
        if (d.error) {
          rebuildDiskUsageMountOptions([]);
          box.textContent = "";
          box.appendChild(errorBox(d.error));
          return;
        }
        var rows = d.rows || [];
        rebuildDiskUsageMountOptions(rows);
        if (!rows.length) {
          box.textContent = "";
          box.appendChild(empty("节点没有返回磁盘信息"));
          return;
        }
        var trs = rows.map(function (r) {
          return el("tr", null, [
            el("td", null, [el("span", { class: "mono", text: r.filesystem })]),
            el("td", { text: r.type || "—" }),
            el("td", { text: fmtValue(r.size, "B") }),
            el("td", { text: fmtValue(r.used, "B") }),
            el("td", { text: fmtValue(r.avail, "B") }),
            el("td", { text: r.usePct + "%" }),
            el("td", null, [el("span", { class: "mono", text: r.mountPoint })])
          ]);
        });
        setBody("machine-disk", panel(table(
          ["文件系统", "类型", "容量", "已用", "可用", "使用率", "挂载点"], trs
        )));
        if (d.collectedAt) note.textContent = "采集于 " + fmtTime(d.collectedAt);
      })
      .catch(function (err) {
        if (id !== machineId) return;
        rebuildDiskUsageMountOptions([]);
        box.textContent = "";
        box.appendChild(errorBox(err.message));
      });
  }

  function stopDiskUsagePoll() {
    if (diskUsageTimer) {
      clearTimeout(diskUsageTimer);
      diskUsageTimer = null;
    }
    diskUsageJobId = null;
    diskUsagePollCount = 0;
  }

  var DISK_USAGE_SKIP_TYPES = {
    tmpfs: true, devtmpfs: true, proc: true, sysfs: true, devpts: true,
    cgroup: true, cgroup2: true, pstore: true, securityfs: true, debugfs: true,
    tracefs: true, configfs: true, fusectl: true, mqueue: true, hugetlbfs: true,
    binfmt_misc: true, autofs: true, rpc_pipefs: true, nsfs: true, bpf: true,
    efivarfs: true, selinuxfs: true, ramfs: true, nfsd: true, rootfs: true,
    devfs: true
  };
  var DISK_USAGE_SKIP_PREFIXES = [
    "fuse.", "fuse", "nfs", "smb", "cifs", "sshfs", "davfs", "9p",
    "ceph", "glusterfs", "afs", "lustre", "gpfs", "beegfs"
  ];

  function isAnalyzableDiskType(type) {
    var t = String(type == null ? "" : type).trim().toLowerCase();
    if (!t) return true;
    if (DISK_USAGE_SKIP_TYPES[t]) return false;
    for (var i = 0; i < DISK_USAGE_SKIP_PREFIXES.length; i++) {
      if (t.indexOf(DISK_USAGE_SKIP_PREFIXES[i]) === 0) return false;
    }
    return true;
  }

  function setDiskUsageMountPlaceholder(select) {
    if (!select) return;
    select.textContent = "";
    select.appendChild(el("option", { value: "", text: "选择挂载点" }));
    select.value = "";
  }

  function rebuildDiskUsageMountOptions(rows) {
    var select = document.getElementById("machine-disk-usage-mount");
    diskUsageMounts = [];
    diskUsageMount = "";
    diskUsageMountsLoaded = true;
    if (!select) return;
    setDiskUsageMountPlaceholder(select);
    var seen = {};
    (rows || []).forEach(function (r) {
      if (!r || !r.mountPoint) return;
      var mp = String(r.mountPoint);
      if (!isAnalyzableDiskType(r.type)) return;
      if (seen[mp]) return;
      seen[mp] = true;
      var typeText = r.type != null && r.type !== "" ? r.type : "—";
      var pctText = r.usePct != null && r.usePct !== "" ? r.usePct + "%" : "—";
      select.appendChild(el("option", {
        value: mp,
        text: mp + "（" + typeText + "，" + pctText + "）"
      }));
      diskUsageMounts.push(mp);
    });
    select.value = "";
    syncDiskUsageControls();
  }

  function resetDiskUsage() {
    stopDiskUsagePoll();
    diskUsageMachine = null;
    diskUsageBusy = false;
    diskUsageTab = "dirs";
    diskUsageResult = null;
    diskUsageMount = "";
    diskUsageMounts = [];
    diskUsageMountsLoaded = false;
    diskUsageCaps = null;
    var box = document.getElementById("machine-disk-usage");
    if (box) {
      box.textContent = "";
      box.hidden = true;
    }
    var btn = document.getElementById("machine-disk-usage-btn");
    if (btn) {
      btn.textContent = "容量分析";
      btn.disabled = true;
      btn.title = "";
      btn.hidden = true;
    }
    var select = document.getElementById("machine-disk-usage-mount");
    if (select) {
      setDiskUsageMountPlaceholder(select);
      select.disabled = true;
      select.title = "";
      select.hidden = me.diskUsage === false;
    }
  }

  function syncDiskUsageControls() {
    var select = document.getElementById("machine-disk-usage-mount");
    var btn = document.getElementById("machine-disk-usage-btn");
    var box = document.getElementById("machine-disk-usage");
    if (!btn) return;
    if (me.diskUsage === false) {
      if (select) {
        select.hidden = true;
        select.disabled = true;
        select.title = "";
      }
      btn.hidden = true;
      btn.disabled = true;
      btn.title = "";
      if (box) {
        box.textContent = "";
        box.hidden = true;
      }
      return;
    }
    btn.hidden = false;
    if (select) select.hidden = false;
    if (diskUsageCaps == null) {
      if (select) { select.disabled = true; select.title = ""; }
      btn.disabled = true;
      btn.title = "";
      return;
    }
    if (diskUsageCaps.indexOf("diskusage") < 0) {
      if (select) { select.disabled = true; select.title = "节点不支持容量分析（需升级 agent）"; }
      btn.disabled = true;
      btn.title = "节点不支持容量分析（需升级 agent）";
      return;
    }
    if (!diskUsageMountsLoaded) {
      if (select) { select.disabled = true; select.title = ""; }
      btn.disabled = true;
      btn.title = "";
      return;
    }
    if (!diskUsageMounts.length) {
      if (select) { select.disabled = true; select.title = "没有可分析的本地挂载点"; }
      btn.disabled = true;
      btn.title = "没有可分析的本地挂载点";
      return;
    }
    if (select) {
      select.disabled = diskUsageBusy;
      select.title = "";
    }
    if (diskUsageBusy) {
      btn.disabled = true;
      btn.title = "";
      return;
    }
    if (!diskUsageMount) {
      btn.disabled = true;
      btn.title = "请先选择挂载点";
      return;
    }
    btn.disabled = false;
    btn.title = "";
  }

  function onDiskUsageMountChange() {
    var select = document.getElementById("machine-disk-usage-mount");
    diskUsageMount = select ? select.value : "";
    if (!diskUsageBusy) {
      var box = document.getElementById("machine-disk-usage");
      if (box) {
        box.textContent = "";
        box.hidden = true;
      }
      var btn = document.getElementById("machine-disk-usage-btn");
      if (btn) btn.textContent = "容量分析";
      diskUsageResult = null;
    }
    syncDiskUsageControls();
  }

  function updateDiskUsageButton(m) {
    diskUsageCaps = (m && m.capabilities) || [];
    syncDiskUsageControls();
  }

  function startDiskUsage() {
    var btn = document.getElementById("machine-disk-usage-btn");
    var box = document.getElementById("machine-disk-usage");
    var select = document.getElementById("machine-disk-usage-mount");
    if (!btn || btn.disabled || diskUsageBusy || !machineId) return;
    var mp = select ? select.value : "";
    if (!mp) {
      syncDiskUsageControls();
      return;
    }
    diskUsageMount = mp;
    stopDiskUsagePoll();
    var id = machineId;
    diskUsageMachine = id;
    diskUsageBusy = true;
    diskUsageTab = "dirs";
    diskUsageResult = null;
    if (box) {
      box.hidden = false;
      box.textContent = "";
      box.appendChild(el("div", { class: "disk-usage-status", text: "扫描中… · 挂载点 " + mp }));
    }
    btn.textContent = "分析中…";
    btn.title = "";
    syncDiskUsageControls();
    getJSON("/console/api/machines/" + encodeURIComponent(id) + "/disk/usage", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ mountPoint: mp })
    }).then(function (res) {
      if (diskUsageMachine !== id) return;
      var jobId = res && res.jobId;
      if (!jobId) throw new Error("服务端未返回任务编号");
      diskUsageJobId = jobId;
      diskUsagePollCount = 0;
      pollDiskUsage(id, jobId);
    }).catch(function (err) {
      if (diskUsageMachine !== id) return;
      diskUsageFail(err && err.message ? err.message : "容量分析启动失败");
    });
  }

  function pollDiskUsage(id, jobId) {
    if (diskUsageMachine !== id || diskUsageJobId !== jobId) return;
    if (diskUsagePollCount >= 120) {
      diskUsageFail("分析超时，请重试");
      return;
    }
    diskUsagePollCount += 1;
    getJSON("/console/api/machines/" + encodeURIComponent(id) + "/disk/usage?jobId=" + encodeURIComponent(jobId), {
      headers: { "Accept": "application/json", "X-Paw-Activity": "0" }
    })
      .then(function (st) {
        if (diskUsageMachine !== id || diskUsageJobId !== jobId) return;
        if (!st) {
          diskUsageFail("容量分析返回为空");
          return;
        }
        if (st.state === "done") {
          stopDiskUsagePoll();
          diskUsageBusy = false;
          diskUsageResult = st.result || {};
          renderDiskUsage(st, diskUsageResult);
          diskUsageFinishButton();
          return;
        }
        if (st.state === "failed" || st.state === "unknown") {
          var msg = st.error || (st.state === "unknown" ? "任务状态未知，请重试" : "容量分析失败");
          diskUsageFail(msg);
          return;
        }
        if (diskUsagePollCount >= 120) {
          diskUsageFail("分析超时，请重试");
          return;
        }
        diskUsageTimer = setTimeout(function () {
          diskUsageTimer = null;
          pollDiskUsage(id, jobId);
        }, 1000);
      })
      .catch(function (err) {
        if (diskUsageMachine !== id || diskUsageJobId !== jobId) return;
        diskUsageFail(err && err.message ? err.message : "容量分析轮询失败");
      });
  }

  function diskUsageFail(msg) {
    stopDiskUsagePoll();
    diskUsageBusy = false;
    var box = document.getElementById("machine-disk-usage");
    if (box) {
      box.hidden = false;
      box.textContent = "";
      box.appendChild(errorBox(msg || "容量分析失败"));
    }
    diskUsageFinishButton();
  }

  function diskUsageFinishButton() {
    var btn = document.getElementById("machine-disk-usage-btn");
    if (!btn) return;
    btn.textContent = "重新分析";
    syncDiskUsageControls();
  }

  function renderDiskUsage(st, result) {
    var box = document.getElementById("machine-disk-usage");
    if (!box) return;
    var res = result || {};
    box.hidden = false;
    box.textContent = "";
    var status = "扫描完成 · 耗时 " + (res.durationMs != null ? res.durationMs : 0) + " ms";
    var mountPoint = res.mountPoint || diskUsageMount;
    if (mountPoint) status += " · 挂载点 " + mountPoint;
    status += " · 条目 " + (res.scannedEntries != null ? res.scannedEntries : 0) +
      "（目录 " + (res.scannedDirs != null ? res.scannedDirs : 0) +
      " / 文件 " + (res.scannedFiles != null ? res.scannedFiles : 0) + "）";
    if (res.skipped) status += " · 跳过 " + res.skipped;
    var fsCount = (res.filesystems || []).length;
    if (fsCount) status += " · 文件系统 " + fsCount;
    if (st && st.finishedAt) status += " · 完成于 " + fmtTime(st.finishedAt);
    box.appendChild(el("div", { class: "disk-usage-status", text: status }));
    if (res.truncated) {
      box.appendChild(el("div", { class: "disk-usage-warn", text: "结果不完整：" + (res.truncatedReason || "扫描被截断") }));
    }

    var tabBox = el("div", { class: "container-tabs", role: "tablist", "aria-label": "容量分析结果" });
    var dirBtn = el("button", {
      type: "button", class: "btn-quiet", role: "tab", text: "目录 TOP10",
      "data-disk-tab": "dirs", "aria-controls": "machine-disk-usage-body"
    });
    var fileBtn = el("button", {
      type: "button", class: "btn-quiet", role: "tab", text: "文件 TOP10",
      "data-disk-tab": "files", "aria-controls": "machine-disk-usage-body"
    });
    var body = el("div", { id: "machine-disk-usage-body", role: "tabpanel" });

    function paint() {
      Array.prototype.forEach.call(tabBox.querySelectorAll("button"), function (b) {
        var on = b.getAttribute("data-disk-tab") === diskUsageTab;
        b.classList.toggle("is-active", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      });
      body.textContent = "";
      var files = diskUsageTab === "files";
      var items = files ? (res.topFiles || []) : (res.topDirs || []);
      if (!items.length) {
        body.appendChild(empty("没有可展示的数据"));
        return;
      }
      var headers = ["排名", files ? "文件路径" : "目录路径", "占用", "使用率", "挂载点"];
      var rows = items.map(function (it, idx) {
        var rank = it.rank != null ? it.rank : (idx + 1);
        var pct = Number(it.usagePct);
        if (!isFinite(pct)) pct = 0;
        return el("tr", null, [
          el("td", { text: String(rank) }),
          el("td", null, [el("span", { class: "mono", text: it.path || "—" })]),
          el("td", { text: fmtValue(it.size, "B") }),
          el("td", { text: pct.toFixed(2) + "%" }),
          el("td", null, [el("span", { class: "mono", text: it.mountPoint || "—" })])
        ]);
      });
      body.appendChild(panel(table(headers, rows)));
    }

    dirBtn.addEventListener("click", function () { diskUsageTab = "dirs"; paint(); });
    fileBtn.addEventListener("click", function () { diskUsageTab = "files"; paint(); });
    tabBox.appendChild(dirBtn);
    tabBox.appendChild(fileBtn);
    box.appendChild(tabBox);
    box.appendChild(body);
    paint();
  }

  // ── 主机详情：进程解析 ────────────────────────────

  function fmtBytes(n) {
    if (n == null || n === "") return "—";
    var v = Number(n);
    if (!isFinite(v)) return "—";
    var units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    var i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return (i === 0 ? String(v) : v.toFixed(1)) + " " + units[i];
  }

  function fmtPct(v) {
    if (v == null || v === "") return "—";
    var n = Number(v);
    if (!isFinite(n)) return "—";
    return n.toFixed(2) + "%";
  }

  function fmtDuration(sec) {
    if (sec == null || sec === "") return "—";
    var s = Number(sec);
    if (!isFinite(s) || s < 0) return "—";
    s = Math.floor(s);
    var d = Math.floor(s / 86400); s %= 86400;
    var h = Math.floor(s / 3600); s %= 3600;
    var m = Math.floor(s / 60); s %= 60;
    var out = "";
    if (d > 0) out += d + "天";
    if (h > 0 || d > 0) out += h + "小时";
    if (m > 0 || h > 0 || d > 0) out += m + "分";
    out += s + "秒";
    return out;
  }

  function fmtCpuTimeMs(ms) {
    if (ms == null || ms === "") return "—";
    var n = Number(ms);
    if (!isFinite(n) || n < 0) return "—";
    if (n < 60000) return (n / 1000).toFixed(2) + " s";
    return fmtDuration(n / 1000);
  }

  function procUnavailable(detail, names) {
    var un = detail && Array.isArray(detail.unavailable) ? detail.unavailable : [];
    for (var i = 0; i < names.length; i += 1) {
      if (un.indexOf(names[i]) >= 0) return true;
    }
    return false;
  }

  function procFieldValue(detail, names, raw, formatter) {
    if (names && names.length && procUnavailable(detail, names)) return "无权限读取";
    if (raw == null || raw === "") return "—";
    if (formatter) return formatter(raw);
    return String(raw);
  }

  function procWarnBlock(lines, title) {
    var wrap = el("div", { class: "proc-warn" });
    if (title) wrap.appendChild(el("div", { class: "proc-warn-title", text: title }));
    var ul = el("ul", { class: "proc-warn-list" });
    (lines || []).forEach(function (line) {
      ul.appendChild(el("li", { text: String(line) }));
    });
    wrap.appendChild(ul);
    return wrap;
  }

  function procNicePriority(d) {
    var nice = d.nice != null && d.nice !== "" ? String(d.nice) : "—";
    var prio = d.priority != null && d.priority !== "" ? String(d.priority) : "—";
    if (nice === "—" && prio === "—") return "—";
    return nice + " / " + prio;
  }

  function procDetailCard(title, detail) {
    var d = detail || {};
    var card = el("div", { class: "proc-detail-card" });
    card.appendChild(el("div", { class: "proc-detail-title", text: title }));
    var warns = Array.isArray(d.warnings) ? d.warnings.filter(Boolean) : [];
    if (warns.length) card.appendChild(procWarnBlock(warns, "权限提示"));
    var fields = [
      ["PID", procFieldValue(d, null, d.pid), false],
      ["PPID", procFieldValue(d, null, d.ppid), false],
      ["进程名", procFieldValue(d, null, d.name), false],
      ["用户", procFieldValue(d, null, d.user), false],
      ["状态", procFieldValue(d, ["status", "state"], d.state), false],
      ["CPU%", procFieldValue(d, null, d.cpuPct, fmtPct), false],
      ["内存%", procFieldValue(d, null, d.memPct, fmtPct), false],
      ["RSS", procFieldValue(d, null, d.rssBytes, fmtBytes), false],
      ["VMS", procFieldValue(d, null, d.vmsBytes, fmtBytes), false],
      ["Swap", procFieldValue(d, null, d.swapBytes, fmtBytes), false],
      ["线程数", procFieldValue(d, null, d.threads), false],
      ["Nice / Priority", procNicePriority(d), false],
      ["启动时间", procFieldValue(d, null, d.startedAt, fmtTime), false],
      ["运行时长", procFieldValue(d, null, d.runTimeSeconds, fmtDuration), false],
      ["CPU 时间", procFieldValue(d, null, d.cpuTimeMs, fmtCpuTimeMs), false],
      ["可执行文件", procFieldValue(d, ["exe"], d.exe), true],
      ["工作目录", procFieldValue(d, ["cwd"], d.cwd), true],
      ["命令行", procFieldValue(d, ["cmdline"], d.cmdline), true],
      ["文件描述符数", procFieldValue(d, ["fd", "fdCount"], d.fdCount), false],
      ["自愿上下文切换", procFieldValue(d, null, d.voluntaryCtxSwitches), false],
      ["非自愿上下文切换", procFieldValue(d, null, d.nonvoluntaryCtxSwitches), false]
    ];
    var grid = el("div", { class: "proc-detail-grid" });
    fields.forEach(function (f) {
      var val = f[1];
      var valNode = el("span", {
        class: "proc-field-value mono" + (val === "无权限读取" ? " is-denied" : ""),
        text: val
      });
      grid.appendChild(el("div", { class: "proc-field" + (f[2] ? " is-wide" : "") }, [
        el("span", { class: "proc-field-label", text: f[0] }),
        valNode
      ]));
    });
    card.appendChild(grid);
    return card;
  }

  function procMergeDetails(a, b) {
    var out = {};
    Object.keys(a || {}).forEach(function (k) { out[k] = a[k]; });
    Object.keys(b || {}).forEach(function (k) {
      if (out[k] == null || out[k] === "") out[k] = b[k];
    });
    var un = [];
    [a, b].forEach(function (d) {
      (d && Array.isArray(d.unavailable) ? d.unavailable : []).forEach(function (x) {
        if (un.indexOf(x) < 0) un.push(x);
      });
    });
    out.unavailable = un;
    var warns = [];
    [a, b].forEach(function (d) {
      (d && Array.isArray(d.warnings) ? d.warnings : []).forEach(function (x) {
        if (x && warns.indexOf(x) < 0) warns.push(x);
      });
    });
    out.warnings = warns;
    return out;
  }

  function procTopTable(title, items, kind, unavailableFor) {
    var wrap = el("div", { class: "proc-table-card" });
    wrap.appendChild(el("div", { class: "proc-section-title", text: title }));
    var list = Array.isArray(items) ? items : [];
    if (!list.length) {
      wrap.appendChild(empty("暂无进程数据"));
      return wrap;
    }
    var cpuFirst = kind === "cpu";
    var headers = cpuFirst
      ? ["排名", "PID", "进程", "用户", "CPU%", "内存", "内存%"]
      : ["排名", "PID", "进程", "用户", "内存", "内存%", "CPU%"];
    var trs = list.map(function (p, idx) {
      p = p || {};
      var rank = p.rank != null ? p.rank : (idx + 1);
      var nameCell = el("td", { class: "proc-name-cell" });
      nameCell.appendChild(el("span", { class: "proc-name", text: p.name || "—" }));
      var cmd = p.cmdline != null ? String(p.cmdline).trim() : "";
      if (!cmd) {
        var un = unavailableFor ? unavailableFor(p.pid) : [];
        cmd = un.indexOf("cmdline") >= 0 ? "无权限读取" : "—";
      }
      nameCell.appendChild(el("div", { class: "proc-cmd", text: cmd }));
      var cells = [
        el("td", { class: "num", text: String(rank) }),
        el("td", { class: "mono", text: p.pid != null ? String(p.pid) : "—" }),
        nameCell,
        el("td", { text: p.user || "—" })
      ];
      if (cpuFirst) {
        cells.push(el("td", { class: "num", text: fmtPct(p.cpuPct) }));
        cells.push(el("td", { class: "num", text: fmtBytes(p.rssBytes) }));
        cells.push(el("td", { class: "num", text: fmtPct(p.memPct) }));
      } else {
        cells.push(el("td", { class: "num", text: fmtBytes(p.rssBytes) }));
        cells.push(el("td", { class: "num", text: fmtPct(p.memPct) }));
        cells.push(el("td", { class: "num", text: fmtPct(p.cpuPct) }));
      }
      return el("tr", null, cells);
    });
    wrap.appendChild(panel(table(headers, trs)));
    return wrap;
  }

  function renderProcessAnalysis(snap) {
    var box = document.getElementById("machine-processes");
    if (!box) return;
    var s = snap || {};
    box.hidden = false;
    box.textContent = "";
    var sampleMs = s.sampleMs != null && s.sampleMs !== "" && isFinite(Number(s.sampleMs))
      ? (Number(s.sampleMs) / 1000).toFixed(1)
      : "—";
    var total = s.totalProcesses != null ? s.totalProcesses : "—";
    var skipped = s.skipped != null ? s.skipped : "—";
    var sampledAt = s.sampledAt ? fmtTime(s.sampledAt) : "—";
    box.appendChild(el("div", {
      class: "proc-status",
      text: "采样 " + sampleMs + " s · 进程 " + total + " · 跳过 " + skipped + " · 采集于 " + sampledAt
    }));
    var topWarnings = Array.isArray(s.warnings) ? s.warnings.filter(Boolean) : [];
    if (topWarnings.length) box.appendChild(procWarnBlock(topWarnings, "警告"));

    var cpuDetail = s.topCpuDetail || null;
    var memDetail = s.topMemDetail || null;
    var detailByPid = {};
    [cpuDetail, memDetail].forEach(function (d) {
      if (d && d.pid != null) detailByPid[String(d.pid)] = d;
    });
    function unavailableFor(pid) {
      if (pid == null) return [];
      var d = detailByPid[String(pid)];
      return d && Array.isArray(d.unavailable) ? d.unavailable : [];
    }

    var tables = el("div", { class: "proc-tables" });
    tables.appendChild(procTopTable("CPU TOP10", s.topCpu, "cpu", unavailableFor));
    tables.appendChild(procTopTable("内存 TOP10", s.topMem, "mem", unavailableFor));
    box.appendChild(tables);

    var cards = [];
    if (cpuDetail && memDetail && cpuDetail.pid != null && cpuDetail.pid === memDetail.pid) {
      cards.push({ title: "CPU / 内存最高进程", detail: procMergeDetails(cpuDetail, memDetail) });
    } else {
      if (cpuDetail) cards.push({ title: "CPU 最高进程", detail: cpuDetail });
      if (memDetail) cards.push({ title: "内存最高进程", detail: memDetail });
    }
    if (cards.length) {
      var grid = el("div", { class: "proc-detail-cards" });
      cards.forEach(function (c) {
        grid.appendChild(procDetailCard(c.title, c.detail));
      });
      box.appendChild(grid);
    }
  }

  function resetProcessAnalysis() {
    procScanSeq += 1;
    procScanMachine = null;
    procScanBusy = false;
    procScanResult = null;
    procScanCaps = null;
    var box = document.getElementById("machine-processes");
    if (box) {
      box.textContent = "";
      box.hidden = true;
    }
    var note = document.getElementById("machine-processes-note");
    if (note) note.textContent = "";
    var btn = document.getElementById("machine-processes-btn");
    if (btn) {
      btn.textContent = "解析进程";
      btn.disabled = true;
      btn.title = "";
      btn.hidden = true;
    }
  }

  function syncProcessControls() {
    var btn = document.getElementById("machine-processes-btn");
    var box = document.getElementById("machine-processes");
    var note = document.getElementById("machine-processes-note");
    if (!btn) return;
    if (me.procScan === false) {
      btn.hidden = true;
      btn.disabled = true;
      btn.title = "";
      if (box) {
        box.textContent = "";
        box.hidden = true;
      }
      if (note) note.textContent = "";
      return;
    }
    btn.hidden = false;
    if (procScanCaps == null) {
      btn.disabled = true;
      btn.title = "";
      return;
    }
    if (procScanCaps.indexOf("procscan") < 0) {
      btn.disabled = true;
      btn.title = "节点不支持进程解析（需升级 agent）";
      return;
    }
    if (procScanBusy) {
      btn.disabled = true;
      btn.title = "";
      return;
    }
    btn.disabled = false;
    btn.title = "";
  }

  function updateProcessButton(m) {
    procScanCaps = (m && m.capabilities) || [];
    syncProcessControls();
  }

  function startProcessAnalysis() {
    var btn = document.getElementById("machine-processes-btn");
    var box = document.getElementById("machine-processes");
    var note = document.getElementById("machine-processes-note");
    if (!btn || btn.disabled || procScanBusy || !machineId) return;
    if (me.procScan === false) return;
    if (procScanCaps == null || procScanCaps.indexOf("procscan") < 0) return;
    var id = machineId;
    procScanSeq += 1;
    var seq = procScanSeq;
    procScanMachine = id;
    procScanBusy = true;
    procScanResult = null;
    if (note) note.textContent = "";
    if (box) {
      box.hidden = false;
      box.textContent = "";
      box.appendChild(el("div", { class: "proc-status", text: "正在解析进程，请稍候…" }));
    }
    btn.textContent = "解析中…";
    syncProcessControls();
    getJSON("/console/api/machines/" + encodeURIComponent(id) + "/processes")
      .then(function (snap) {
        if (procScanMachine !== id || procScanSeq !== seq) return;
        procScanBusy = false;
        procScanResult = snap || {};
        renderProcessAnalysis(procScanResult);
        btn.textContent = "重新解析";
        syncProcessControls();
      })
      .catch(function (err) {
        if (procScanMachine !== id || procScanSeq !== seq) return;
        procScanBusy = false;
        if (box) {
          box.hidden = false;
          box.textContent = "";
          box.appendChild(errorBox(err && err.message ? err.message : "进程解析失败"));
        }
        btn.textContent = "重新解析";
        syncProcessControls();
      });
  }

  function renderMachineInfo(box, m) {
    var wl = m.whitelist || {};
    var perms = m.queryPerms || { allowed: 0, total: 0 };
    function list(v) { return (v || []).length ? v.join(", ") : "—"; }
    var rows = [
      ["机器 ID", m.hostIp || m.id],
      ["机器标识", m.id],
      ["平台", m.platform || "—"],
      ["Agent 版本", m.agentVersion || "—"],
      ["能力", (m.capabilities || []).join(", ") || "—"],
      ["白名单版本", (m.appliedVersion || 0) + " / " + (m.whitelistVersion || 0)],
      ["登记时间", fmtTime(m.enrolledAt)],
      ["最后心跳", fmtTime(m.lastSeenAt)],
      ["paths.read", list(wl.read), function () { openWhitelistEditor(m, "read"); }],
      ["writeRoots", list(wl.write), function () { openWhitelistEditor(m, "write"); }],
      ["execDirs", list(wl.exec), function () { openWhitelistEditor(m, "exec"); }],
      ["denyPaths", list(wl.deny), function () { openWhitelistEditor(m, "deny"); }],
      ["managedScriptDir", wl.scriptDir || "—", function () { openWhitelistEditor(m, "scriptDir"); }],
      ["默认权限（查询命令权限）", perms.allowed + " / " + perms.total,
        function () { openQueryPermEditor(m.id); }]
    ];
    box.textContent = "";
    var trs = rows.map(function (r) {
      var act = el("td");
      if (r[2]) {
        act.appendChild(el("button", { type: "button", class: "btn-quiet", text: "编辑", onclick: r[2] }));
      }
      return el("tr", null, [
        el("td", { text: r[0] }),
        el("td", null, [el("span", { class: "mono", text: r[1] == null ? "—" : String(r[1]) })]),
        act
      ]);
    });
    box.appendChild(el("div", { class: "table-wrap" }, [table(["系统信息", "值", "操作"], trs)]));
    box.appendChild(el("div", { id: "qperm-editor", class: "qperm-editor" }));
  }

  // openWhitelistEditor 在系统信息表下面展开白名单编辑框。
  // paths.read / writeRoots 一行一个目录；execDirs / denyPaths 一行一条；
  // managedScriptDir 单行路径。根目录与系统常规目录由服务端拒绝，保存后随心跳下发。
  function openWhitelistEditor(m, field) {
    var host = document.getElementById("qperm-editor");
    if (!host) return;
    var wl = m.whitelist || {};
    var meta = {
      read: {
        label: "paths.read（只读根目录）",
        placeholder: "一行一个绝对路径，如 /opt/app/data",
        value: (wl.read || []).join("\n"),
        multiline: true,
        hint: "编辑 paths.read：一行一个目录；不能是 / 或 /bin、/root 这类系统常规目录；保存后随心跳下发，节点确认后才生效"
      },
      write: {
        label: "writeRoots（写入根目录）",
        placeholder: "一行一个绝对路径，如 /opt/app/up",
        value: (wl.write || []).join("\n"),
        multiline: true,
        hint: "编辑 writeRoots：一行一个目录；不能是 / 或 /bin、/root 这类系统常规目录；保存后随心跳下发，节点确认后才生效"
      },
      exec: {
        label: "execDirs（可执行白名单）",
        placeholder: "一行一个可执行文件或目录，如 /bin/echo",
        value: (wl.exec || []).join("\n"),
        multiline: true,
        hint: "编辑 execDirs：一行一个可执行文件或目录，必须是绝对路径且不能是 / 或含 ..；保存后随心跳下发，节点确认后才生效"
      },
      deny: {
        label: "denyPaths（强制拒绝路径）",
        placeholder: "一行一个规则，如 *.pem 或 /etc/shadow",
        value: (wl.deny || []).join("\n"),
        multiline: true,
        hint: "编辑 denyPaths：一行一个规则，支持绝对路径、通配符（如 *.pem）、纯文件名；保存后随心跳下发，节点确认后才生效"
      },
      scriptDir: {
        label: "managedScriptDir（受管脚本目录）",
        placeholder: "绝对路径，如 /opt/paw-demo/scripts",
        value: wl.scriptDir || "",
        multiline: false,
        hint: "编辑 managedScriptDir：必须是绝对路径且不能是 / 或系统常规目录；留空表示不配置；保存后随心跳下发，节点确认后才生效"
      }
    }[field];
    if (!meta) return;
    var input;
    if (meta.multiline) {
      input = el("textarea", {
        class: "whitelist-input", rows: "4", spellcheck: "false",
        placeholder: meta.placeholder
      });
    } else {
      input = el("input", {
        type: "text", class: "whitelist-input whitelist-input-single",
        spellcheck: "false", placeholder: meta.placeholder
      });
    }
    input.value = meta.value;
    var save = el("button", {
      type: "button", class: "btn-approve", text: "保存",
      onclick: function () {
        var lines = input.value.split("\n").map(function (s) { return s.trim(); })
          .filter(function (s) { return s !== ""; });
        var body = {
          read: field === "read" ? lines : (wl.read || []),
          write: field === "write" ? lines : (wl.write || []),
          version: m.whitelistVersion || 0
        };
        if (field === "exec") body.exec = lines;
        if (field === "deny") body.deny = lines;
        if (field === "scriptDir") body.scriptDir = input.value.trim();
        save.disabled = true;
        getJSON("/console/api/machines/" + encodeURIComponent(m.id) + "/whitelist", {
          method: "PUT",
          headers: { "Accept": "application/json", "Content-Type": "application/json" },
          body: JSON.stringify(body)
        }).then(function () {
          host.textContent = "";
          loadMachineDetail();
        }).catch(function (err) {
          save.disabled = false;
          host.appendChild(errorBox(err.message));
        });
      }
    });
    var cancel = el("button", {
      type: "button", class: "btn-quiet", text: "取消",
      onclick: function () { host.textContent = ""; }
    });
    host.textContent = "";
    host.appendChild(el("div", {
      class: "qperm-head",
      text: meta.hint
    }));
    host.appendChild(input);
    host.appendChild(el("div", { class: "qperm-actions" }, [save, cancel]));
    input.focus();
  }

  // openQueryPermEditor 在系统信息表下面展开勾选面板。
  // 命令清单由服务端给，前端不硬编码——加命令只改后端目录。
  function openQueryPermEditor(machineId) {
    var host = document.getElementById("qperm-editor");
    if (!host) return;
    host.textContent = "加载中…";
    getJSON("/console/api/machines/" + encodeURIComponent(machineId) + "/query-perms")
      .then(function (state) { renderQueryPermEditor(host, machineId, state); })
      .catch(function (err) {
        host.textContent = "";
        host.appendChild(errorBox(err.message));
      });
  }

  function renderQueryPermEditor(host, machineId, state) {
    host.textContent = "";
    var inputs = [];
    var groups = (state.groups || []).map(function (g) {
      var items = g.entries.map(function (e) {
        var cb = el("input", { type: "checkbox" });
        cb.checked = !!e.checked;
        inputs.push({ cmd: e.cmd, box: cb });
        return el("label", { class: "qperm-item" }, [
          cb,
          el("span", { class: "mono", text: e.cmd }),
          el("span", { class: "qperm-label", text: e.label })
        ]);
      });
      return el("div", { class: "qperm-group" }, [
        el("div", { class: "qperm-group-name", text: g.name }),
        el("div", { class: "qperm-items" }, items)
      ]);
    });

    var save = el("button", {
      type: "button", class: "btn-approve", text: "保存",
      onclick: function () {
        var allowed = inputs.filter(function (i) { return i.box.checked; })
          .map(function (i) { return i.cmd; });
        save.disabled = true;
        getJSON("/console/api/machines/" + encodeURIComponent(machineId) + "/query-perms", {
          method: "PUT",
          headers: { "Accept": "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ allowed: allowed })
        }).then(function () {
          host.textContent = "";
          loadMachineDetail();
        }).catch(function (err) {
          save.disabled = false;
          host.appendChild(errorBox(err.message));
        });
      }
    });
    var cancel = el("button", {
      type: "button", class: "btn-quiet", text: "取消",
      onclick: function () { host.textContent = ""; }
    });

    host.appendChild(el("div", { class: "qperm-head", text: "查询命令权限：勾选 MCP 允许执行的只读查询命令" }));
    groups.forEach(function (g) { host.appendChild(g); });
    host.appendChild(el("div", { class: "qperm-actions" }, [save, cancel]));
  }

  function fmtValue(v, unit) {
    if (v == null || !isFinite(v)) return "—";
    if (unit === "%") return v.toFixed(1) + "%";
    if (unit === "B") {
      var units = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return v.toFixed(i === 0 ? 0 : 1) + " " + units[i];
    }
    return v.toFixed(2);
  }

  function chartCard(title, series) {
    var pts = (series && series.points) || [];
    var unit = (series && series.unit) || "";
    var card = el("div", { class: "chart-card" });

    card.appendChild(el("div", { class: "chart-head" }, [
      el("span", { class: "chart-title", text: title }),
      el("span", { class: "chart-latest mono", text: pts.length ? fmtValue(pts[pts.length - 1].avg, unit) : "—" })
    ]));

    if (!pts.length) {
      card.appendChild(el("div", { class: "chart-empty", text: "这段时间没有数据" }));
      return card;
    }

    var W = 720, H = 160, PAD = 6;
    var t0 = pts[0].ts, t1 = pts[pts.length - 1].ts;
    var lo = Infinity, hi = -Infinity, sum = 0;
    pts.forEach(function (p) {
      if (p.avg < lo) lo = p.avg;
      if (p.avg > hi) hi = p.avg;
      sum += p.avg;
    });
    var y0, y1;
    if (unit === "%") {
      y0 = 0; y1 = 100;
    } else {
      var pad = (hi - lo) * 0.1 || Math.max(Math.abs(hi) * 0.05, 1);
      y0 = lo - pad; y1 = hi + pad;
      if (lo >= 0 && y0 < 0) y0 = 0;
    }
    function sx(ts) { return t1 === t0 ? PAD : PAD + (ts - t0) / (t1 - t0) * (W - 2 * PAD); }
    function sy(v) { return H - PAD - (v - y0) / (y1 - y0) * (H - 2 * PAD); }

    var line = pts.map(function (p, i) {
      return (i ? "L" : "M") + sx(p.ts).toFixed(1) + " " + sy(p.avg).toFixed(1);
    }).join(" ");
    var area = line + " L" + sx(t1).toFixed(1) + " " + sy(y0).toFixed(1) +
               " L" + sx(t0).toFixed(1) + " " + sy(y0).toFixed(1) + " Z";

    var wrap = el("div", { class: "chart-svg" });
    var NS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", title);
    var areaPath = document.createElementNS(NS, "path");
    areaPath.setAttribute("class", "chart-area");
    areaPath.setAttribute("d", area);
    var linePath = document.createElementNS(NS, "path");
    linePath.setAttribute("class", "chart-line");
    linePath.setAttribute("d", line);
    svg.appendChild(areaPath);
    svg.appendChild(linePath);
    wrap.appendChild(svg);
    card.appendChild(wrap);

    card.appendChild(el("div", { class: "chart-foot" }, [
      el("span", { text: "最小 " + fmtValue(lo, unit) }),
      el("span", { text: "最大 " + fmtValue(hi, unit) }),
      el("span", { text: "平均 " + fmtValue(sum / pts.length, unit) }),
      el("span", { text: pts.length + " 个点" })
    ]));
    return card;
  }

  function renderCharts(box, series) {
    box.textContent = "";
    var byMetric = {};
    series.forEach(function (s) {
      (byMetric[s.metric] = byMetric[s.metric] || []).push(s);
    });
    var shown = 0;
    CHART_METRICS.forEach(function (cm) {
      (byMetric[cm.metric] || []).forEach(function (s) {
        var title = cm.title + (s.dim ? "（" + s.dim + "）" : "");
        box.appendChild(chartCard(title, s));
        shown++;
      });
    });
    if (!shown) box.appendChild(empty("这台机器还没有上报指标"));
  }


  document.addEventListener("DOMContentLoaded", function () {
    var settingsBtn = document.getElementById("settings-btn");
    var settingsMenu = document.getElementById("settings-menu");
    var settingsDropdown = document.getElementById("settings-dropdown");
    function closeSettings() {
      if (settingsDropdown) settingsDropdown.hidden = true;
      if (settingsBtn) settingsBtn.setAttribute("aria-expanded", "false");
    }
    if (settingsBtn && settingsDropdown) {
      settingsBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        var open = settingsDropdown.hidden;
        settingsDropdown.hidden = !open;
        settingsBtn.setAttribute("aria-expanded", open ? "true" : "false");
      });
      document.addEventListener("click", function (ev) {
        if (settingsMenu && !settingsMenu.contains(ev.target)) closeSettings();
      });
    }
    var settingsProfile = document.getElementById("settings-profile");
    if (settingsProfile) settingsProfile.addEventListener("click", function () {
      closeSettings();
      if (location.hash !== "#profile") history.replaceState(null, "", "#profile");
      show("profile");
    });
    var logout = document.getElementById("settings-logout");
    if (logout) logout.addEventListener("click", function () {
      closeSettings();
      stopIdleWatch();
      getJSON("/console/api/auth/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })
        .then(function () { location.href = "/console"; }).catch(function () { location.href = "/console"; });
    });
    var tc = document.getElementById("token-create");
    if (tc) tc.addEventListener("click", createToken);
    var tes = document.getElementById("token-edit-save");
    if (tes) tes.addEventListener("click", saveTokenPerms);
    var tec = document.getElementById("token-edit-cancel");
    if (tec) tec.addEventListener("click", closeTokenEditModal);
    var temclose = document.getElementById("token-edit-modal-close");
    if (temclose) temclose.addEventListener("click", closeTokenEditModal);
    var temodal = document.getElementById("token-edit-modal");
    if (temodal) temodal.addEventListener("click", function (e) { if (e.target === temodal) closeTokenEditModal(); });
    var pwc = document.getElementById("pw-change");
    if (pwc) pwc.addEventListener("click", changeMyPassword);
    var pwg = document.getElementById("pw-generate");
    if (pwg) pwg.addEventListener("click", generatePassword);
    var aro = document.getElementById("account-roles-open");
    if (aro) aro.addEventListener("click", openRoleModal);
    var rmok = document.getElementById("role-modal-ok");
    if (rmok) rmok.addEventListener("click", confirmRoleModal);
    var rmc = document.getElementById("role-modal-cancel");
    if (rmc) rmc.addEventListener("click", closeRoleModal);
    var rmclose = document.getElementById("role-modal-close");
    if (rmclose) rmclose.addEventListener("click", closeRoleModal);
    var rmodal = document.getElementById("role-modal");
    if (rmodal) rmodal.addEventListener("click", function (e) { if (e.target === rmodal) closeRoleModal(); });
    var asave = document.getElementById("account-save");
    if (asave) asave.addEventListener("click", saveAccount);
    var aadd = document.getElementById("account-add");
    if (aadd) aadd.addEventListener("click", function () { resetAccountForm(); openFormModal("account-modal"); });
    var acancel = document.getElementById("account-cancel");
    if (acancel) acancel.addEventListener("click", function () { resetAccountForm(); closeFormModal("account-modal"); });
    var amclose = document.getElementById("account-modal-close");
    if (amclose) amclose.addEventListener("click", function () { resetAccountForm(); closeFormModal("account-modal"); });
    var amodal = document.getElementById("account-modal");
    if (amodal) amodal.addEventListener("click", function (e) { if (e.target === amodal) { resetAccountForm(); closeFormModal("account-modal"); } });
    var rsave = document.getElementById("role-save");
    if (rsave) rsave.addEventListener("click", saveRole);
    var radd = document.getElementById("role-add");
    if (radd) radd.addEventListener("click", function () { resetRoleForm(); openFormModal("role-form-modal"); });
    var rcancel = document.getElementById("role-cancel");
    if (rcancel) rcancel.addEventListener("click", function () { resetRoleForm(); closeFormModal("role-form-modal"); });
    var rmformclose = document.getElementById("role-form-modal-close");
    if (rmformclose) rmformclose.addEventListener("click", function () { resetRoleForm(); closeFormModal("role-form-modal"); });
    var rformmodal = document.getElementById("role-form-modal");
    if (rformmodal) rformmodal.addEventListener("click", function (e) { if (e.target === rformmodal) { resetRoleForm(); closeFormModal("role-form-modal"); } });
    var processesMachineSel = document.getElementById("processes-machine");
    if (processesMachineSel) processesMachineSel.addEventListener("change", loadProcessesForMachine);
    var processesRefresh = document.getElementById("processes-refresh");
    if (processesRefresh) processesRefresh.addEventListener("click", refreshProcessTab);
    var processStartBtn = document.getElementById("process-start-btn");
    if (processStartBtn) processStartBtn.addEventListener("click", function () { runProcessFromForm("start"); });
    var processStopBtn = document.getElementById("process-stop-btn");
    if (processStopBtn) processStopBtn.addEventListener("click", function () { runProcessFromForm("stop"); });
    var processStateBtn = document.getElementById("process-state-btn");
    if (processStateBtn) processStateBtn.addEventListener("click", loadProcessConfigs);
    var processCfgAdd = document.getElementById("process-cfg-add");
    if (processCfgAdd) processCfgAdd.addEventListener("click", function () { openProcessConfigModal(null); });
    var processCfgSave = document.getElementById("process-cfg-save");
    if (processCfgSave) processCfgSave.addEventListener("click", saveProcessConfig);
    var processCfgCancel = document.getElementById("process-cfg-cancel");
    if (processCfgCancel) processCfgCancel.addEventListener("click", function () { resetProcessConfigForm(); closeFormModal("process-cfg-modal"); });
    var processCfgModalClose = document.getElementById("process-cfg-modal-close");
    if (processCfgModalClose) processCfgModalClose.addEventListener("click", function () { resetProcessConfigForm(); closeFormModal("process-cfg-modal"); });
    var processCfgModal = document.getElementById("process-cfg-modal");
    if (processCfgModal) processCfgModal.addEventListener("click", function (e) { if (e.target === processCfgModal) { resetProcessConfigForm(); closeFormModal("process-cfg-modal"); } });
    var processTabs = document.getElementById("process-tabs");
    if (processTabs) processTabs.addEventListener("click", function (ev) {
      var btn = ev.target.closest ? ev.target.closest("button[data-process-tab]") : null;
      if (!btn) return;
      switchProcessTab(btn.getAttribute("data-process-tab"));
    });
    var processBatchQuery = document.getElementById("process-batch-query");
    if (processBatchQuery) processBatchQuery.addEventListener("submit", function (e) { e.preventDefault(); loadProcessBatch(false); });
    var processBatchReset = document.getElementById("process-batch-reset");
    if (processBatchReset) processBatchReset.addEventListener("click", function () {
      ["process-batch-ip", "process-batch-path", "process-batch-mark"].forEach(function (id) {
        var n = document.getElementById(id);
        if (n) n.value = "";
      });
      loadProcessBatch(false);
    });
    var processBatchStart = document.getElementById("process-batch-start");
    if (processBatchStart) processBatchStart.addEventListener("click", function () { runProcessBatch("start"); });
    var processBatchStop = document.getElementById("process-batch-stop");
    if (processBatchStop) processBatchStop.addEventListener("click", function () { runProcessBatch("stop"); });
    var processBatchClear = document.getElementById("process-batch-clear");
    if (processBatchClear) processBatchClear.addEventListener("click", function () {
      processBatchSelected = {};
      renderProcessBatch(processBatchLastErrors);
    });
    loadMe();
  });
})();
