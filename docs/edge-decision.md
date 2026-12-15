# Edge Decision API（P1）

网关、WAF、ADC 或 Node Agent 在转发请求前调用本接口，获得 `allow / challenge / block / steer` 决策；平台复用 Guard 的白名单、隔离、blocklist 与风险引擎。

鉴权复用 `NODE_AUTH_TOKEN`：

```http
X-Node-Token: <NODE_AUTH_TOKEN>
```

## 1. 决策

```http
POST /api/edge/decision
Content-Type: application/json
X-Node-Token: <token>
```

请求体：

```json
{
  "src_ip": "203.0.113.5",
  "host": "app.example.com",
  "path": "/wp-login.php",
  "query": "",
  "method": "POST",
  "ua": "claude-cli/1.0",
  "headers": {
    "accept": "text/html",
    "accept-language": "en-US,en;q=0.9"
  },
  "tls": {"ja3": "...", "ja4": "...", "sni": "app.example.com"},
  "flow": {"bytes": 1234, "duration_ms": 200, "dst_port": 443},
  "agent_hint": "claude_code",
  "canary_echo": false
}
```

响应：

```json
{
  "decision": "steer",
  "risk_decision": "isolate",
  "score": 75,
  "confidence": 0.75,
  "signals": ["ai_agent_ua_detected", "missing_human_headers", "agent_product:claude_code"],
  "rule_id": "edge:ai_agent_ua_detected",
  "ttl_s": 300,
  "block_ttl_s": 300,
  "steer": {"pool": "tarpit", "target": "10.0.0.5:48777"},
  "agent_product": "Claude Code",
  "event_id": 123
}
```

决策语义：

| decision | 含义 |
|---|---|
| `allow` | 放行到真实业务 |
| `challenge` | 返回 JS 挑战/人机验证 |
| `block` | 拒绝（403 或网关封禁） |
| `steer` | 将来源流量牵引到 `steer.target`（需 `EDGE_STEER_ENABLED=true` 且配置目标） |

自动封禁：`block`/`steer` 且 `EDGE_AUTO_BLOCK_ENABLED=true` 时，平台写入 `edge_blocks` 表，TTL 默认 300 秒；网关通过 blocklist 接口同步。

## 2. Blocklist 同步

```http
GET /api/edge/blocklist?since=1760000000
X-Node-Token: <token>
```

返回当前未过期、未撤销的条目：

```json
{
  "server_time": "2026-12-15T08:00:00+00:00",
  "entries": [
    {
      "id": 1,
      "ip": "203.0.113.5",
      "action": "block",
      "reason": "ai_agent_ua_detected,missing_human_headers",
      "rule_id": "edge:ai_agent_ua_detected",
      "ttl_s": 300,
      "created_at": "2026-12-15T07:58:00Z",
      "expires_at": "2026-12-15T08:03:00Z",
      "created_by": "edge-auto"
    }
  ]
}
```

`since` 支持 Unix 秒或 ISO8601；网关本地缓存，按 `expires_at` 自动过期，平台不可达时 fail-open。

## 3. 手动封禁 / 解封

```http
POST /api/edge/block
X-Node-Token: <token>

{"ip":"203.0.113.5","action":"block","ttl_s":300,"reason":"manual","node_name":"dc1-edge"}
```

```http
POST /api/edge/unblock
X-Node-Token: <token>

{"ip":"203.0.113.5","node_name":"dc1-edge"}
```

带 `node_name` 时同时给该节点排队任务：

- `block` → `firewall-block`
- `steer` → `steer`
- `unblock` → `firewall-unblock`

## 4. OpenResty / Nginx 接入示例

Nginx `auth_request` 的子请求默认是 GET，且不能直接带 JSON 请求体；推荐用 OpenResty `access_by_lua_block`（或 WAF/ADC 插件）调用：

```nginx
location / {
    access_by_lua_block {
        local http = require "resty.http"
        local cjson = require "cjson.safe"

        local httpc = http.new()
        httpc:set_timeout(50) -- ms; fail-open if platform is slow
        local body = cjson.encode({
            src_ip = ngx.var.remote_addr,
            host = ngx.var.host,
            path = ngx.var.uri,
            query = ngx.var.args or "",
            method = ngx.req.get_method(),
            ua = ngx.var.http_user_agent or "",
            headers = ngx.req.get_headers(20, true),
        })
        local res, err = httpc:request_uri("http://127.0.0.1:4877/api/edge/decision", {
            method = "POST",
            body = body,
            headers = {
                ["Content-Type"] = "application/json",
                ["X-Node-Token"] = os.getenv("NODE_AUTH_TOKEN"),
            },
        })
        if err or not res or res.status ~= 200 then
            return -- fail-open
        end
        local data = cjson.decode(res.body)
        if not data then return end
        if data.decision == "block" then
            return ngx.exit(403)
        elseif data.decision == "challenge" then
            return ngx.redirect("/_challenge?next=" .. ngx.escape_uri(ngx.var.request_uri))
        elseif data.decision == "steer" and data.steer and data.steer.target then
            -- gateway-specific: rewrite upstream/route to tarpit pool
            ngx.var.upstream_tarpit = data.steer.target
        end
    }

    proxy_pass http://app-backend:80;
}
```

> 生产环境应使用内网/回环调用、连接池和本地决策缓存；决策接口超时/异常时保持 fail-open，不影响真实业务。

## 5. Node Agent 任务

`scripts/node_agent.py` 新增：

| task_type | 作用 |
|---|---|
| `firewall-block` | 对 `ips`/`ip` 在 INPUT/FORWARD 插入 DROP，可选 `ttl_s` 定时解封 |
| `firewall-unblock` | 删除该 IP 的标记规则（filter + NAT） |
| `steer` | 对 `ips`/`ip` 的 80/443 做 DNAT 到 `target`（host:port） |

默认仍为 dry-run；只有 `--apply` 才真正执行 iptables。所有规则带 `agentcapture-node` 注释标记，只回收本 Agent 自己的规则。
