-- core_007_host_ip.sql
--
-- 机器的通信 IP：agent 上报的、它到 CP 的源地址。
--
-- 为什么要存而不是每次现算：控制台要按 IP 认机器，而这个地址只有节点自己
-- 知道（多网卡时选哪张网卡由节点的路由决定）。存在 machines 上，列表和
-- 详情都能直接显示。
--
-- 空字符串表示还没上报（老版本 agent，或刚登记还没心跳）。

ALTER TABLE machines ADD COLUMN host_ip TEXT NOT NULL DEFAULT '';
