# SOC Bridge（P2）

多源告警/日志接入、实体关联、事件案件、AI 研判与规则候选反馈。

## 1. 接入 API

```http
POST /api/soc/ingest
Content-Type: application/json
X-SOC-Token: <SOC_INGEST_TOKEN 或 NODE_AUTH_TOKEN>
```

请求：

```json
{
  "source_system": "waf-prod",
  "format": "ecs",
  "events": [
    {
      "@timestamp": "2026-12-15T08:00:00Z",
      "event": {"category": "authentication", "action": "login_failure", "severity": 70},
      "source": {"ip": "203.0.113.5"},
      "host": {"name": "edge-01"},
      "user": {"name": "admin"},
      "message": "multiple failed logins",
      "threat": {"technique": {"id": "T1110"}}
    }
  ]
}
```

支持格式：

| format | 说明 |
|---|---|
| `generic` | 直接字段：source_ip / dest_ip / host / user / category / action / severity / message / techniques |
| `ecs` | Elastic Common Schema：`event.*`、`source.ip`、`destination.ip`、`host.name`、`user.name`、`threat.technique` |
| `ocsf` | OCSF：`src_endpoint`、`dst_endpoint`、`device`、`actor.user`、`severity_id`、`finding_info`、`attacks` |
| `syslog` | `syslog` 数组或 events[].line，解析 RFC5424 / RFC3164 |

响应：

```json
{"status":"ok","accepted":2,"incidents_created":1,"incidents_updated":1,"incident_ids":["inc_ab12cd34ef56"]}
```

## 2. 关联与案件

- 关联键：`source_ip` → `host` → `user` → `source_system`；
- 默认 24 小时窗口（`SOC_INCIDENT_WINDOW_MINUTES=1440`）；
- 同一实体的多源事件合并到同一 `open/investigating` 事件；
- 事件记录：来源系统、实体、ATT&CK 技术、关联 Event ID、严重度、状态、负责人、备注。

页面：

```text
/admin/incidents
/admin/incidents/{incident_id}
```

支持：

- 状态：待研判 / 调查中 / 已确认 / 误报 / 已关闭；
- 负责人与备注；
- 时间线（原始事件）；
- AI 研判（摘要、假设、下一步、证据引用、置信度）；
- 反馈：确认事件 / 标记误报；
- 规则候选：确认事件后生成 `technique × signal` 候选，人工通过/拒绝。

## 3. 配置

```env
SOC_INGEST_ENABLED=true
SOC_INGEST_TOKEN=          # 为空时回退 NODE_AUTH_TOKEN
SOC_MAX_BATCH=200
SOC_INCIDENT_WINDOW_MINUTES=1440
```

## 4. 说明

- AI 研判为基于证据的确定性分析，不调用外部模型；高危动作仍需人工确认。
- 规则候选只做人工审核记录，不会自动改写线上检测规则。
- 所有来源事件仍写入 `events` 表（`event_type=soc_event`），可被攻击流量、来源画像和告警管道消费。
