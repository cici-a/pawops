package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"paw/internal/core/dbcrypto"
	"paw/internal/core/dbquery"
)

type dbErrorBody struct {
	Error string `json:"error"`
	Layer string `json:"layer,omitempty"`
}

func writeDBError(w http.ResponseWriter, err error) {
	layer := dbquery.LayerOf(err)
	code := http.StatusBadRequest
	switch layer {
	case "sql":
		code = http.StatusBadRequest
	case "config":
		code = http.StatusBadRequest
		if errors.Is(err, dbcrypto.ErrNoKey) || strings.Contains(err.Error(), dbcrypto.ErrNoKey.Error()) {
			code = http.StatusServiceUnavailable
		}
	case "readonly", "db":
		code = http.StatusBadGateway
	}
	writeJSON(w, code, dbErrorBody{Error: err.Error(), Layer: layer})
}

func decodeDBReq(r *http.Request, out any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(out)
}

func dbSourceSummary(in dbquery.SourceInput) string {
	raw, _ := json.Marshal(map[string]any{
		"name": in.Name, "dialect": in.Dialect, "host": in.Host, "port": in.Port,
		"database": in.Database, "username": in.Username, "tlsMode": in.TLSMode,
		"enabled": in.Enabled,
	})
	return string(raw)
}

func dbQuerySummary(sourceID, sqlText string) string {
	sqlText = strings.TrimSpace(sqlText)
	if len(sqlText) > 300 {
		sqlText = sqlText[:300] + "…"
	}
	raw, _ := json.Marshal(map[string]string{"sourceId": sourceID, "sql": sqlText})
	return string(raw)
}

// handleDBSources GET/POST /console/api/db/sources
func (c *Console) handleDBSources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := c.db.List(r.Context())
		if err != nil {
			writeDBError(w, err)
			return
		}
		addressQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("address")))
		dialectQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("dialect")))
		out := make([]dbquery.SourceView, 0, len(items))
		for _, s := range items {
			if addressQ != "" && !strings.Contains(strings.ToLower(s.Host+":"+strconv.Itoa(s.Port)), addressQ) {
				continue
			}
			if dialectQ != "" && !strings.Contains(strings.ToLower(s.Dialect), dialectQ) {
				continue
			}
			out = append(out, s)
		}
		writeJSON(w, http.StatusOK, map[string]any{"sources": out})
	case http.MethodPost:
		var in dbquery.SourceInput
		if err := decodeDBReq(r, &in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		summary := dbSourceSummary(in)
		if err := c.auditWrite(r.Context(), "db.source.create", "", summary, "started"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败，操作已取消")
			return
		}
		view, err := c.db.Create(r.Context(), in)
		if err != nil {
			_ = c.auditWrite(r.Context(), "db.source.create", "", summary, "error")
			writeDBError(w, err)
			return
		}
		if err := c.auditWrite(r.Context(), "db.source.create", "", summary, "ok"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败")
			return
		}
		writeJSON(w, http.StatusOK, view)
	default:
		consoleMethodNotAllowed(w, "GET, POST")
	}
}

// handleDBSourceAction 处理 /api/db/sources/{id} 与 /{id}/test。
func (c *Console) handleDBSourceAction(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/db/sources/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		http.NotFound(w, r)
		return
	}
	id := strings.TrimSpace(parts[0])
	if len(parts) == 2 && parts[1] == "test" {
		if r.Method != http.MethodPost {
			consoleMethodNotAllowed(w, http.MethodPost)
			return
		}
		summary := `{"id":` + mustJSONString(id) + `}`
		if err := c.auditWrite(r.Context(), "db.source.test", "", summary, "started"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败，操作已取消")
			return
		}
		err := c.db.Test(r.Context(), id)
		if err != nil {
			_ = c.auditWrite(r.Context(), "db.source.test", "", summary, "error")
			writeDBError(w, err)
			return
		}
		if err := c.auditWrite(r.Context(), "db.source.test", "", summary, "ok"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
		return
	}
	if len(parts) != 1 {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		view, ok, err := c.db.Get(r.Context(), id)
		if err != nil {
			writeDBError(w, err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusNotFound, "数据源不存在")
			return
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPut:
		var in dbquery.SourceInput
		if err := decodeDBReq(r, &in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		summary := dbSourceSummary(in)
		if err := c.auditWrite(r.Context(), "db.source.update", "", summary, "started"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败，操作已取消")
			return
		}
		view, err := c.db.Update(r.Context(), id, in)
		if err != nil {
			_ = c.auditWrite(r.Context(), "db.source.update", "", summary, "error")
			writeDBError(w, err)
			return
		}
		if err := c.auditWrite(r.Context(), "db.source.update", "", summary, "ok"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败")
			return
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodDelete:
		summary := `{"id":` + mustJSONString(id) + `}`
		if err := c.auditWrite(r.Context(), "db.source.delete", "", summary, "started"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败，操作已取消")
			return
		}
		ok, err := c.db.Delete(r.Context(), id)
		if err != nil {
			_ = c.auditWrite(r.Context(), "db.source.delete", "", summary, "error")
			writeDBError(w, err)
			return
		}
		if !ok {
			_ = c.auditWrite(r.Context(), "db.source.delete", "", summary, "error")
			writeJSONError(w, http.StatusNotFound, "数据源不存在")
			return
		}
		if err := c.auditWrite(r.Context(), "db.source.delete", "", summary, "ok"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "审计写入失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	default:
		consoleMethodNotAllowed(w, "GET, PUT, DELETE")
	}
}

type dbQueryReq struct {
	SourceID string `json:"sourceId"`
	SQL      string `json:"sql"`
}

func (c *Console) handleDBQuery(w http.ResponseWriter, r *http.Request) {
	c.handleDBQueryMode(w, r, false)
}

func (c *Console) handleDBExplain(w http.ResponseWriter, r *http.Request) {
	c.handleDBQueryMode(w, r, true)
}

func (c *Console) handleDBQueryMode(w http.ResponseWriter, r *http.Request, explain bool) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in dbQueryReq
	if err := decodeDBReq(r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	tool := "db.query"
	if explain {
		tool = "db.explain"
	}
	summary := dbQuerySummary(in.SourceID, in.SQL)
	if err := c.auditWrite(r.Context(), tool, "", summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "审计写入失败，操作已取消")
		return
	}
	var res dbquery.Result
	var err error
	if explain {
		res, err = c.db.Explain(r.Context(), in.SourceID, in.SQL)
	} else {
		res, err = c.db.Query(r.Context(), in.SourceID, in.SQL)
	}
	if err != nil {
		_ = c.auditWrite(r.Context(), tool, "", summary, "error")
		writeDBError(w, err)
		return
	}
	if err := c.auditWrite(r.Context(), tool, "", summary, "ok"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "审计写入失败")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func mustJSONString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
