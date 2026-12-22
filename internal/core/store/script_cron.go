package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strings"
)

// CronScriptRow 是脚本页的一行：crontab 解析出来的脚本，按 (机器, 脚本路径) 聚合。
//
// 同一脚本在 crontab 里可能有多条调度（不同时间点），合并成一行，调度周期
// 用 " ; " 拼起来；日志路径、默认传参取第一条非空值。
type CronScriptRow struct {
	MachineID   string
	HostIP      string
	Name        string
	Description string
	ScriptPath  string
	LogPath     string
	Schedule    string
	Args        string
}

// ListCronScripts 读脚本页的聚合列表。
//
// name 与 host 都是大小写不敏感的子串匹配，两个条件同时生效；host 同时匹配
// 主机上报的通信 IP 与 machineId。描述以人为更新的（script_meta）为准，
// 没更新过才用 crontab 里紧邻的标签注释。
func (s *Store) ListCronScripts(ctx context.Context, name, host string) ([]CronScriptRow, error) {
	nameQ := strings.ToLower(strings.TrimSpace(name))
	hostQ := strings.ToLower(strings.TrimSpace(host))

	rows, err := s.db.QueryContext(ctx, `
		SELECT e.machine_id, COALESCE(m.host_ip, ''), e.script_path, e.log_path,
		       e.schedule, e.args, COALESCE(e.description, ''),
		       COALESCE(sm.description, '')
		FROM cron_entries e
		LEFT JOIN machines m ON m.machine_id = e.machine_id
		LEFT JOIN script_meta sm ON sm.machine_id = e.machine_id AND sm.script_path = e.script_path
		WHERE e.enabled = 1 AND e.script_path <> ''
		ORDER BY e.machine_id, e.script_path, e.line_no`)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return []CronScriptRow{}, nil
		}
		return nil, fmt.Errorf("store: 列脚本失败: %w", err)
	}
	defer rows.Close()

	type key struct{ machine, path string }
	order := []key{}
	byKey := map[key]*CronScriptRow{}
	scheds := map[key][]string{}

	for rows.Next() {
		var machineID, hostIP, scriptPath, logPath, schedule, args, desc, metaDesc string
		if err := rows.Scan(&machineID, &hostIP, &scriptPath, &logPath,
			&schedule, &args, &desc, &metaDesc); err != nil {
			return nil, fmt.Errorf("store: 读脚本失败: %w", err)
		}
		k := key{machineID, scriptPath}
		v, ok := byKey[k]
		if !ok {
			v = &CronScriptRow{
				MachineID:  machineID,
				HostIP:     hostIP,
				Name:       path.Base(scriptPath),
				ScriptPath: scriptPath,
			}
			byKey[k] = v
			order = append(order, k)
		}
		// 描述以人为更新的为准；没更新过才用 crontab 里紧邻的标签注释。
		if metaDesc != "" {
			v.Description = metaDesc
		} else if v.Description == "" && desc != "" {
			v.Description = desc
		}
		if v.LogPath == "" && logPath != "" {
			v.LogPath = logPath
		}
		if v.Args == "" && args != "" {
			v.Args = args
		}
		if schedule != "" && !containsString(scheds[k], schedule) {
			scheds[k] = append(scheds[k], schedule)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读脚本失败: %w", err)
	}

	out := []CronScriptRow{}
	for _, k := range order {
		v := byKey[k]
		v.Schedule = strings.Join(scheds[k], " ; ")
		if nameQ != "" && !strings.Contains(strings.ToLower(v.Name), nameQ) {
			continue
		}
		if hostQ != "" {
			hay := strings.ToLower(v.HostIP + " " + v.MachineID)
			if !strings.Contains(hay, hostQ) {
				continue
			}
		}
		out = append(out, *v)
	}
	return out, nil
}

// CronScriptExists 判断这条脚本是否真的出现在该机器的 crontab 解析结果里。
//
// 重跑只能跑 crontab 里解析出来的脚本，不能拿它当任意命令入口。
func (s *Store) CronScriptExists(ctx context.Context, machineID, scriptPath string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM cron_entries WHERE machine_id = ? AND script_path = ? AND enabled = 1 LIMIT 1`,
		machineID, scriptPath).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: 查脚本失败: %w", err)
	}
	return true, nil
}

// CronScriptRunAs 返回该脚本在 crontab 里的运行用户（空串表示当前用户）。
// 同一脚本路径若配置了多个不同 run_as，返回错误，调用方应拒绝重跑。
func (s *Store) CronScriptRunAs(ctx context.Context, machineID, scriptPath string) (string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT run_as FROM cron_entries WHERE machine_id = ? AND script_path = ? AND enabled = 1`,
		machineID, scriptPath)
	if err != nil {
		return "", fmt.Errorf("store: 查脚本运行用户失败: %w", err)
	}
	defer rows.Close()
	got := ""
	for rows.Next() {
		var runAs string
		if err := rows.Scan(&runAs); err != nil {
			return "", fmt.Errorf("store: 查脚本运行用户失败: %w", err)
		}
		if got == "" {
			got = runAs
		} else if got != runAs {
			return "", errors.New("同一脚本配置了多个不同的运行用户，无法确定以哪个身份重跑")
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("store: 查脚本运行用户失败: %w", err)
	}
	return got, nil
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
