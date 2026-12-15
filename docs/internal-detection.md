# 内部纵深检测（P1.5）

AgentCapture 接收流量传感器（Zeek/Suricata/NetFlow）与终端 EDR-lite 的归一化事件，在服务端完成持久化、横向移动与隐蔽行为检测，并写入统一事件流。

## 1. 接入

```http
POST /api/internal/events
Content-Type: application/json
X-Internal-Token: <INTERNAL_SENSOR_TOKEN 或 NODE_AUTH_TOKEN>
```

```json
{
  "sensor_id": "zeek-dmz-01",
  "kind": "traffic",
  "events": [
    {
      "event_type": "smb",
      "ts": "2026-12-15T08:00:00Z",
      "source_ip": "10.0.7.21",
      "source_host": "ws-021.corp.local",
      "dest_ip": "10.0.7.11",
      "dest_host": "db-prod-01.internal",
      "dest_port": 445,
      "protocol": "smb",
      "user": "svc_backup"
    }
  ]
}
```

终端示例：

```json
{
  "sensor_id": "edr-lite-01",
  "kind": "endpoint",
  "events": [
    {
      "event_type": "persistence",
      "source_ip": "10.0.7.21",
      "source_host": "ws-021.corp.local",
      "user": "svc_backup",
      "process": "bash",
      "parent_process": "sshd",
      "command_line": "echo '@reboot /tmp/.cache/updater &' | crontab -",
      "persistence_type": "cron",
      "path": "/var/spool/cron/crontabs/svc_backup"
    }
  ]
}
```

响应：

```json
{"status":"ok","accepted":2,"detections":2,"telemetry":0,"by_type":{"internal_lateral":1,"internal_persistence":1}}
```

## 2. 检测规则

| 类别 | 事件类型 | 典型信号 |
|---|---|---|
| 持久化 | `internal_persistence` | `persistence_created` / `persistence_command` / `persistence_file` |
| 横向移动 | `internal_lateral` | `lateral_flow` / `lateral_admin_protocol` / `lateral_tool` / `lateral_credential_reuse` |
| 隐蔽行为 | `internal_covert` | `dns_tunneling_suspect` / `covert_execution` / `tls_nonstandard_port` / `beacon_like_repetition` |
| 原始遥测 | `internal_telemetry` | 无命中时保留，供关系图与回溯 |

检测结果写入 `events` 表，`event_type` 为 `internal_*`，并带 `signals_json`、`risk_score` 与归一化 `payload_json`，可在攻击流量、来源画像和告警管道中统一查看。

## 3. 页面

`/admin/internal-detection`：

- 指标卡：遥测事件、持久化、横向移动、隐蔽行为、检测事件、传感器/主机；
- 内部关系图（主机 / 用户 / 进程 / 持久化工件，最多 24 节点）；
- 最近检测事件表；
- 时间窗：24h / 72h / 7d。

## 4. 配置

```env
INTERNAL_DETECTION_ENABLED=true
INTERNAL_SENSOR_TOKEN=          # 为空时回退 NODE_AUTH_TOKEN
INTERNAL_MAX_BATCH=200
```

`INTERNAL_SENSOR_TOKEN` 建议为流量/终端传感器单独配置，避免与网关/节点共用 token。
