-- core_016_multi_role.sql
--
-- 账号改为可绑定多个角色（权限并集）；移除个人权限缩减。
-- 仅新增 user_roles 并回填现有单角色；清空缩减表，防止旧二进制回滚后恢复已取消的缩减项。

CREATE TABLE IF NOT EXISTS user_roles (
  user_id TEXT NOT NULL,
  role_id TEXT NOT NULL,
  PRIMARY KEY (user_id, role_id),
  FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
  FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role_id);

INSERT OR IGNORE INTO user_roles (user_id, role_id)
  SELECT user_id, role_id FROM users WHERE role_id <> '';

DELETE FROM user_denies;
DELETE FROM user_query_denies;
