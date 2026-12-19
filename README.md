# Cloudflare TCP Relay

这是 `PeterHgg` 维护的独立 TCP/TLS 透传服务。它只保留：

- 按 TLS SNI 限定目标域名；
- 只连接 Cloudflare 官方代理 IP 的 `443`；
- HTTPS/WebSocket 真实握手测速和按规则选线；
- 上游首响应超时后自动重试备用 IP；
- 每条规则的连续失败守护和新连接切换；
- 面板认证、配置持久化、健康检查和透传流量监控。

它**不管理 DNS、不写入 AdGuard Home、不提供任意目标代理、不解密 TLS**。

详细部署说明见 [README-透传.md](README-透传.md)。

## 工作方式

```text
客户端 → VPS 高位 TCP 入口 → Cloudflare 官方 IP:443 → 指定 SNI 域名和原落地服务
```

客户端只需把原节点的 `server` 和 `port` 改为 VPS 地址和透传入口；原域名、SNI、Host、WebSocket 路径、UUID 和证书校验保持不变。

## 新连接稳定性

- 每个候选 IP 交错进行 5 次真实握手，全部成功才进入可用列表。
- 已有首选 IP 被替换前，需要连续两轮确认，减少单次波动导致的切换。
- TCP 建立后，如果上游 3 秒内没有返回首个 TLS 字节，原始 ClientHello 会重放到下一个候选。
- 首字节已经返回后不再迁移连接，避免破坏已建立的 TLS 会话。
- 规则守护每分钟使用真实 SNI、路径和握手响应检查；连续两轮失败才切换备用，仅影响新连接。

## 快速启动

```bash
install -d -m 0700 -o 1000 -g 1000 relay-data
if [ ! -e .env ]; then
  (umask 077; printf 'DSA_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env)
fi
docker compose -f compose.relay.yaml up -d --build
```

面板默认只监听 `127.0.0.1:18080`，建议通过 SSH 隧道访问。透传入口端口由面板配置，建议只开放实际使用的高位端口，不要开放 `80/443`。

## 面板功能

- **状态**：服务健康、当前透传首选、握手成功率和中位延迟。
- **透传**：配置入口端口、目标 SNI 域名、HTTPS/WebSocket 模式、路径和 HTTP Host。
- **流量监控**：按服务合计或单条规则查看实际透传上下行字节、速率、峰值和活动连接。

## 配置迁移

旧版配置中的 DNS 实例、域名重写和其他未知字段会被忽略。启动时保留已有 `relay_routes` 和 `relay_selections`；保存配置后只写入纯透传字段。

## 安全边界

- 目标必须是配置规则中的完整域名，客户端 TLS SNI 不匹配时拒绝。
- 上游地址必须属于内置 Cloudflare 官方代理网段，目标端口固定为 `443`。
- 面板 API 需要登录会话和 `DSA_ALLOWED_CIDRS` 来源白名单。
- 透传不终止 TLS，不读取或修改加密后的 HTTP、WebSocket、UUID 或认证内容。

## 环境变量

| 变量 | 说明 |
|---|---|
| `DSA_CONFIG` | 配置文件路径，默认 `config.json` |
| `DSA_LISTEN` | 面板监听地址，Compose 默认 `127.0.0.1:18080` |
| `DSA_ALLOWED_CIDRS` | 面板来源 CIDR 白名单，必须显式配置 |
| `DSA_PASSWORD` | 面板密码 |
| `DSA_SECURE_COOKIES` | HTTPS 反代后设为 `1` |
| `DSA_SKIP_STARTUP_TEST_FILE` | 存在时跳过启动测速，保留已有选线 |
| `TZ` | 容器时区 |

## License

见 [LICENSE](LICENSE)。
