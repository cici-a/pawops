package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"paw/internal/module"
)

// MachineRow 是 machines 表的一行（不含 secret）。
type MachineRow struct {
	ID           string
	IDSource     string
	Platform     string
	AgentVersion string
	Capabilities []string
	HostIP       string
	// QueryPerms 是控制台勾选的查询命令。nil 表示从没配置过（列是空串），
	// 按默认全勾处理；空切片表示一个都不允许。
	QueryPerms       []string
	Whitelist        module.Whitelist
	WhitelistVersion int
	AppliedVersion   int
	EnrolledAt       string
	LastSeenAt       string
}

const machineColumns = `machine_id, machine_id_source, platform, agent_version,
	capabilities, whitelist, whitelist_version, applied_version, enrolled_at,
	COALESCE(last_seen_at, ''), host_ip, query_perms`

func scanMachine(sc interface{ Scan(...any) error }) (MachineRow, error) {
	var (
		m         MachineRow
		capsJSON  string
		whiteJSON string
	)
	var permsJSON string
	err := sc.Scan(&m.ID, &m.IDSource, &m.Platform, &m.AgentVersion,
		&capsJSON, &whiteJSON, &m.WhitelistVersion, &m.AppliedVersion,
		&m.EnrolledAt, &m.LastSeenAt, &m.HostIP, &permsJSON)
	if err != nil {
		return MachineRow{}, err
	}

	if capsJSON != "" {
		if err := json.Unmarshal([]byte(capsJSON), &m.Capabilities); err != nil {
			return MachineRow{}, fmt.Errorf("机器 %s 的 capabilities 不是合法 JSON: %w", m.ID, err)
		}
	}
	if whiteJSON != "" {
		if err := json.Unmarshal([]byte(whiteJSON), &m.Whitelist); err != nil {
			return MachineRow{}, fmt.Errorf("机器 %s 的 whitelist 不是合法 JSON: %w", m.ID, err)
		}
	}
	// query_perms 空串 = 从没配置过，保持 nil；"[]" 是显式空切片。
	if permsJSON != "" {
		if err := json.Unmarshal([]byte(permsJSON), &m.QueryPerms); err != nil {
			return MachineRow{}, fmt.Errorf("机器 %s 的 query_perms 不是合法 JSON: %w", m.ID, err)
		}
	}
	return m, nil
}

// SetQueryPerms 保存一台机器勾选的查询命令。
//
// cmds 必须是已经过 querycmd.Normalize 校验的列表；调用方传空切片表示
// "一个都不允许"，不能传 nil（nil 会被序列化成 "null"，读回来分不清）。
func (s *Store) SetQueryPerms(ctx context.Context, id string, cmds []string) (bool, error) {
	if cmds == nil {
		cmds = []string{}
	}
	b, err := json.Marshal(cmds)
	if err != nil {
		return false, fmt.Errorf("store: 序列化 query_perms 失败: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE machines SET query_perms = ? WHERE machine_id = ?`, string(b), id)
	if err != nil {
		return false, fmt.Errorf("store: 保存 query_perms 失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetWhitelist 保存一台机器的路径白名单（paths.read / writeRoots）。
//
// 只改 read 与 write，其余字段（exec / deny / scriptDir）由调用方从旧白名单
// 带过来原样保留。每次保存 whitelist_version +1，心跳发现 applied < whitelist
// 就把新白名单下发，节点 ack 后才算生效。
func (s *Store) SetWhitelist(ctx context.Context, id string, wl module.Whitelist) (MachineRow, bool, error) {
	return s.SetWhitelistIfVersion(ctx, id, wl, -1)
}

// ErrWhitelistConflict 表示保存时白名单版本已被其他请求推进。
var ErrWhitelistConflict = errors.New("store: 白名单已被其他人修改")

// SetWhitelistIfVersion 在 expectedVersion >= 0 时按版本做乐观锁：
// UPDATE ... WHERE whitelist_version = expectedVersion，受影响 0 行返回
// ErrWhitelistConflict（机器不存在仍返回 ok=false）。expectedVersion < 0 时
// 不校验版本，供内部初始化/测试使用。
func (s *Store) SetWhitelistIfVersion(ctx context.Context, id string, wl module.Whitelist, expectedVersion int) (MachineRow, bool, error) {
	b, err := json.Marshal(wl)
	if err != nil {
		return MachineRow{}, false, fmt.Errorf("store: 序列化 whitelist 失败: %w", err)
	}
	var res sql.Result
	if expectedVersion >= 0 {
		res, err = s.db.ExecContext(ctx, `
			UPDATE machines SET whitelist = ?, whitelist_version = whitelist_version + 1
			WHERE machine_id = ? AND whitelist_version = ?`, string(b), id, expectedVersion)
	} else {
		res, err = s.db.ExecContext(ctx, `
			UPDATE machines SET whitelist = ?, whitelist_version = whitelist_version + 1
			WHERE machine_id = ?`, string(b), id)
	}
	if err != nil {
		return MachineRow{}, false, fmt.Errorf("store: 保存 whitelist 失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if expectedVersion >= 0 {
			if _, ok, merr := s.MachineByID(ctx, id); merr != nil {
				return MachineRow{}, false, merr
			} else if ok {
				return MachineRow{}, false, ErrWhitelistConflict
			}
		}
		return MachineRow{}, false, nil
	}
	m, ok, err := s.MachineByID(ctx, id)
	return m, ok, err
}

// EnrollMachine 登记或重新登记一台机器。
//
// 重新登记会换掉 secret 并把 applied_version 归零，强制节点重新拉白名单；
// whitelist 与 whitelist_version 保留，那是管理端的配置，不该被重装冲掉。
//
// **风险**：自报 machineId 的情况下，谁拿到部署包就能顶替一台已存在的机器。
// P1 的缓解是部署包只有管理端能下载、凭据一次性且 30 分钟过期。
func (s *Store) EnrollMachine(ctx context.Context, m MachineRow, secretHash string) error {
	capsJSON, err := json.Marshal(m.Capabilities)
	if err != nil {
		return fmt.Errorf("store: 序列化 capabilities 失败: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO machines
			(machine_id, machine_id_source, platform, agent_version, capabilities,
			 whitelist, whitelist_version, applied_version, secret_hash, enrolled_at)
		VALUES (?, ?, ?, ?, ?, '{}', 0, 0, ?, ?)
		ON CONFLICT(machine_id) DO UPDATE SET
			machine_id_source = excluded.machine_id_source,
			platform          = excluded.platform,
			agent_version     = excluded.agent_version,
			capabilities      = excluded.capabilities,
			secret_hash       = excluded.secret_hash,
			enrolled_at       = excluded.enrolled_at,
			applied_version   = 0`,
		m.ID, m.IDSource, m.Platform, m.AgentVersion, string(capsJSON),
		secretHash, time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("store: 登记机器 %s 失败: %w", m.ID, err)
	}
	return nil
}

// MachineIDBySecret 按 secret 的 hash 反查 machineId，供 agent 侧认证使用。
func (s *Store) MachineIDBySecret(ctx context.Context, hash string) (string, bool, error) {
	var id string
	err := s.db.QueryRowContext(ctx,
		`SELECT machine_id FROM machines WHERE secret_hash = ?`, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: 查机器 secret 失败: %w", err)
	}
	return id, true, nil
}

// MachineByID 读一台机器。
func (s *Store) MachineByID(ctx context.Context, id string) (MachineRow, bool, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE machine_id = ?`, id)
	m, err := scanMachine(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MachineRow{}, false, nil
	}
	if err != nil {
		return MachineRow{}, false, fmt.Errorf("store: 读机器 %s 失败: %w", id, err)
	}
	return m, true, nil
}

// ListMachineRows 按 machine_id 排序返回全部机器。
func (s *Store) ListMachineRows(ctx context.Context) ([]MachineRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+machineColumns+` FROM machines ORDER BY machine_id`)
	if err != nil {
		return nil, fmt.Errorf("store: 列机器失败: %w", err)
	}
	defer rows.Close()

	var out []MachineRow
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读机器失败: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读机器失败: %w", err)
	}
	return out, nil
}

// TouchMachine 记录心跳：更新版本、能力、白名单确认版本与最后在线时间。
//
// 返回更新后的行，调用方据此判断要不要下发白名单（applied < whitelist）。
func (s *Store) TouchMachine(ctx context.Context, id, agentVersion string, capabilities []string, appliedVersion int, hostIP string, now time.Time) (MachineRow, bool, error) {
	capsJSON, err := json.Marshal(capabilities)
	if err != nil {
		return MachineRow{}, false, fmt.Errorf("store: 序列化 capabilities 失败: %w", err)
	}

	// host_ip 只在节点上报了非空值时更新：老版本 agent 不带这个字段，
	// 不能把已经记下来的地址冲成空。
	res, err := s.db.ExecContext(ctx, `
		UPDATE machines
		SET agent_version = ?, capabilities = ?,
		    applied_version = MAX(0, MIN(?, whitelist_version)),
		    last_seen_at = ?,
		    host_ip = COALESCE(NULLIF(?, ''), host_ip)
		WHERE machine_id = ?`,
		agentVersion, string(capsJSON), appliedVersion,
		now.UTC().Format(time.RFC3339), hostIP, id,
	)
	if err != nil {
		return MachineRow{}, false, fmt.Errorf("store: 更新心跳失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return MachineRow{}, false, nil
	}

	m, ok, err := s.MachineByID(ctx, id)
	return m, ok, err
}

// CreateEnrollToken 存一条一次性注册凭据。machineID 为空表示首次使用时绑定。
func (s *Store) CreateEnrollToken(ctx context.Context, hash, machineID string, expiresAt time.Time) error {
	var mid any
	if machineID != "" {
		mid = machineID
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO enroll_tokens (token_hash, machine_id, expires_at, created_at)
		VALUES (?, ?, ?, ?)`,
		hash, mid, expiresAt.UTC().Format(time.RFC3339),
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("store: 存注册凭据失败: %w", err)
	}
	return nil
}

// RedeemEnrollToken 原子地占用一条一次性凭据。
//
// 占用与"未用过、未过期"在同一个 UPDATE 的 WHERE 里完成——分两步做会留下
// 并发窗口，两个 agent 同时拿同一份凭据就都能注册成功。
//
// 返回凭据上绑定的 machineID（可能为空）与是否占用成功。
func (s *Store) RedeemEnrollToken(ctx context.Context, hash string, now time.Time) (string, bool, error) {
	ts := now.UTC().Format(time.RFC3339)

	res, err := s.db.ExecContext(ctx, `
		UPDATE enroll_tokens SET used_at = ?
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		ts, hash, ts)
	if err != nil {
		return "", false, fmt.Errorf("store: 占用注册凭据失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", false, nil
	}

	var mid sql.NullString
	if err := s.db.QueryRowContext(ctx,
		`SELECT machine_id FROM enroll_tokens WHERE token_hash = ?`, hash).Scan(&mid); err != nil {
		return "", false, fmt.Errorf("store: 读注册凭据失败: %w", err)
	}
	return mid.String, true, nil
}

// UpsertScriptMeta 保存一条脚本的人为描述。
//
// 只存描述：脚本本身来自 crontab 解析，不可改。描述为空串表示"清掉人为描述，
// 回退到 crontab 里的标签注释"。
func (s *Store) UpsertScriptMeta(ctx context.Context, machineID, scriptPath, description string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO script_meta (machine_id, script_path, description, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(machine_id, script_path) DO UPDATE SET
		  description = excluded.description, updated_at = excluded.updated_at`,
		machineID, scriptPath, description, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("store: 保存脚本描述失败: %w", err)
	}
	return nil
}
