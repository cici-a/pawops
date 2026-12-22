package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CronEntry 是一条采集到的定时任务。
type CronEntry struct {
	ID          string
	MachineID   string
	Source      string
	SourceFile  string
	RunAs       string
	Schedule    string
	Command     string
	ScriptPath  string
	LogPath     string
	Args        string
	Description string
	Enabled     bool
	Raw         string
	RawHash     string
	LineNo      int
	Notes       []string
	CollectedAt string
}

// ReplaceCronEntries 全量替换某台机的定时任务条目。
//
// 全量替换而不是增量合并：crontab 是一份整体文件，删掉一行就应当从结果里消失。
// 增量合并的话，被删掉的条目会永远留在库里，看起来像还在跑。
//
// 整个过程在一个事务里——删完还没插完就断电，那台机的任务清单会变成空的。
func (s *Store) ReplaceCronEntries(ctx context.Context, machineID string, entries []CronEntry, collectedAt time.Time) (int, error) {
	if machineID == "" {
		return 0, fmt.Errorf("store: machineID 不能为空")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: 替换定时任务开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM cron_entries WHERE machine_id = ?`, machineID); err != nil {
		return 0, fmt.Errorf("store: 清旧定时任务失败: %w", err)
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO cron_entries
			(id, machine_id, source, source_file, run_as, schedule, command,
			 script_path, log_path, args, description, enabled, raw, raw_hash, line_no, notes, collected_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("store: 准备插入定时任务失败: %w", err)
	}
	defer stmt.Close()

	ts := collectedAt.UTC().Format(time.RFC3339)

	n := 0
	for _, e := range entries {
		notes, err := json.Marshal(e.Notes)
		if err != nil {
			return 0, fmt.Errorf("store: 序列化 notes 失败: %w", err)
		}

		if _, err := stmt.ExecContext(ctx,
			cronEntryID(machineID, e.Source, e.SourceFile, e.RunAs, e.RawHash),
			machineID, e.Source, e.SourceFile, e.RunAs, e.Schedule, e.Command,
			e.ScriptPath, e.LogPath, e.Args, e.Description, boolToInt(e.Enabled),
			e.Raw, e.RawHash, e.LineNo, string(notes), ts,
		); err != nil {
			// 唯一键冲突不该中断整批：同一份文件里完全相同的两行只留一条。
			if strings.Contains(err.Error(), "UNIQUE") {
				continue
			}
			return 0, fmt.Errorf("store: 插入定时任务失败: %w", err)
		}
		n++
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: 替换定时任务提交失败: %w", err)
	}
	return n, nil
}

// ListCronEntries 读某台机的定时任务。machineID 为空表示全部机器。
func (s *Store) ListCronEntries(ctx context.Context, machineID string) ([]CronEntry, error) {
	q := `SELECT id, machine_id, source, source_file, run_as, schedule, command,
			script_path, log_path, args, description, enabled, raw, raw_hash, line_no, notes, collected_at
		  FROM cron_entries`
	args := []any{}
	if machineID != "" {
		q += ` WHERE machine_id = ?`
		args = append(args, machineID)
	}
	q += ` ORDER BY machine_id, source, source_file, line_no`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 读定时任务失败: %w", err)
	}
	defer rows.Close()

	var out []CronEntry
	for rows.Next() {
		var (
			e     CronEntry
			en    int
			notes string
		)
		if err := rows.Scan(&e.ID, &e.MachineID, &e.Source, &e.SourceFile, &e.RunAs,
			&e.Schedule, &e.Command, &e.ScriptPath, &e.LogPath, &e.Args, &e.Description,
			&en, &e.Raw, &e.RawHash, &e.LineNo, &notes, &e.CollectedAt); err != nil {
			return nil, fmt.Errorf("store: 读定时任务失败: %w", err)
		}
		e.Enabled = en != 0
		if notes != "" && notes != "null" {
			if err := json.Unmarshal([]byte(notes), &e.Notes); err != nil {
				return nil, fmt.Errorf("store: 定时任务 %s 的 notes 不是合法 JSON: %w", e.ID, err)
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读定时任务失败: %w", err)
	}
	return out, nil
}

// CronHash 算一行的原文哈希，用作幂等键。
//
// 用整行原文而不是只算命令：改了时间点或改了重定向都应当算另一条任务。
func CronHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func cronEntryID(machineID, source, sourceFile, runAs, rawHash string) string {
	sum := sha256.Sum256([]byte(machineID + "|" + source + "|" + sourceFile + "|" + runAs + "|" + rawHash))
	return "cron_" + hex.EncodeToString(sum[:12])
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
