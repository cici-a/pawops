package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"paw/internal/core/containercmd"
	"paw/internal/core/containerx"
	"paw/internal/proto"
)

type containerHost struct {
	MachineID    string          `json:"machineId"`
	HostIP       string          `json:"hostIp"`
	Platform     string          `json:"platform"`
	AgentVersion string          `json:"agentVersion"`
	Tag          string          `json:"tag"`
	Detail       json.RawMessage `json:"detail"`
	UpdatedAt    string          `json:"updatedAt"`
	LastSeenAt   string          `json:"lastSeenAt"`
}

func containerTag(kind string) string {
	if kind == "k8s" {
		return proto.TagContainerK8s
	}
	return proto.TagContainerDocker
}

// handleContainerHosts GET /console/api/container/{docker|k8s}/hosts
// 列出服务端 machine_tags 中带对应标签的主机；标签由客户端定时探测上报。
func (c *Console) handleContainerHosts(w http.ResponseWriter, r *http.Request, kind string) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	rows, err := c.st.ListMachinesByTag(r.Context(), containerTag(kind))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列容器主机失败")
		return
	}
	ipQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("ip")))
	out := make([]containerHost, 0, len(rows))
	for _, row := range rows {
		if ipQ != "" && !strings.Contains(strings.ToLower(row.HostIP), ipQ) {
			continue
		}
		detail := json.RawMessage(row.Detail)
		if !json.Valid(detail) {
			detail = json.RawMessage(`{}`)
		}
		out = append(out, containerHost{
			MachineID:    row.MachineID,
			HostIP:       row.HostIP,
			Platform:     row.Platform,
			AgentVersion: row.AgentVersion,
			Tag:          row.Tag,
			Detail:       detail,
			UpdatedAt:    row.UpdatedAt,
			LastSeenAt:   row.LastSeenAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

type containerDockerReq struct {
	MachineID string `json:"machineId"`
	Op        string `json:"op"`
	Container string `json:"container,omitempty"`
}

type containerK8sReq struct {
	MachineID     string `json:"machineId"`
	Op            string `json:"op"`
	Resource      string `json:"resource,omitempty"`
	Name          string `json:"name,omitempty"`
	Namespace     string `json:"namespace,omitempty"`
	AllNamespaces bool   `json:"allNamespaces,omitempty"`
	Pod           string `json:"pod,omitempty"`
	ContainerName string `json:"containerName,omitempty"`
}

func decodeContainerReq(r *http.Request, out any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

func hasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

func (c *Console) checkContainerTarget(w http.ResponseWriter, r *http.Request, machineID, kind string) bool {
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return false
	}
	id := strings.TrimSpace(machineID)
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 不能为空")
		return false
	}
	has, err := c.st.MachineHasTag(r.Context(), id, containerTag(kind))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "查主机标签失败")
		return false
	}
	if !has {
		writeJSONError(w, http.StatusForbidden, "目标主机没有 "+containerTag(kind)+" 标签")
		return false
	}
	m, ok, err := c.st.MachineByID(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读主机失败")
		return false
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "机器未注册")
		return false
	}
	if !hasCapability(m.Capabilities, "container") {
		writeJSONError(w, http.StatusBadRequest, "目标主机未上报 container 能力（pawd 未启用容器模块）")
		return false
	}
	return true
}

func (c *Console) auditContainerQuery(r *http.Request, kind, machineID, op string, err error) error {
	code := "ok"
	if err != nil {
		code = "error"
	}
	summary, _ := json.Marshal(map[string]string{"op": op})
	return c.auditWrite(r.Context(), "container."+kind+".query", machineID, string(summary), code)
}

// handleContainerDockerQuery POST /console/api/container/docker/query
func (c *Console) handleContainerDockerQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req containerDockerReq
	if err := decodeContainerReq(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if !c.checkContainerTarget(w, r, req.MachineID, "docker") {
		return
	}
	in := proto.ContainerDockerQueryIn{
		Op:        strings.TrimSpace(req.Op),
		Container: strings.TrimSpace(req.Container),
	}
	if _, err := containercmd.DockerArgv(in); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := containerx.DockerQuery(r.Context(), c.node, req.MachineID, in)
	if aerr := c.auditContainerQuery(r, "docker", req.MachineID, req.Op, err); aerr != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleContainerK8sQuery POST /console/api/container/k8s/query
func (c *Console) handleContainerK8sQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req containerK8sReq
	if err := decodeContainerReq(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if !c.checkContainerTarget(w, r, req.MachineID, "k8s") {
		return
	}
	in := proto.ContainerK8sQueryIn{
		Op:            strings.TrimSpace(req.Op),
		Resource:      strings.TrimSpace(req.Resource),
		Name:          strings.TrimSpace(req.Name),
		Namespace:     strings.TrimSpace(req.Namespace),
		AllNamespaces: req.AllNamespaces,
		Pod:           strings.TrimSpace(req.Pod),
		ContainerName: strings.TrimSpace(req.ContainerName),
	}
	if _, err := containercmd.K8sArgv(in); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := containerx.K8sQuery(r.Context(), c.node, req.MachineID, in)
	if aerr := c.auditContainerQuery(r, "k8s", req.MachineID, req.Op, err); aerr != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}
