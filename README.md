<p align="center">
  <img src="docs/assets/moto-logo.png" alt="Moto 加速摩托与网络线路 Logo" width="480">
</p>

<h1 align="center">Moto</h1>

<p align="center"><strong>在不断变化的网络里，自动找到更值得走的 TCP 路径。</strong></p>

<p align="center">
  <a href="https://github.com/cppla/moto/actions/workflows/ci.yml"><img src="https://github.com/cppla/moto/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/cppla/moto" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/cppla/moto" alt="License"></a>
</p>

Moto 是轻量级、自适应的 TCP 网关，也可以把本地 SOCKS5 或 HTTP/1.1 CONNECT 转换为复用连接的 HTTP/2 或 HTTP/3 CONNECT。应用只连接一个稳定入口，Moto 根据真实连接延迟、近期故障和转发规则，从多个上游、隧道或跨地域节点中动态选路。

## 为什么是 Moto？

- **自适应选路：** 顺序故障切换、首包与 TLS SNI/ALPN 分类、近期建连质量评估、候选竞速、主动健康检查、故障隔离和恢复探测都在一个进程内完成。
- **协议透明：** 默认 `protocol: "tcp"` 不终止 TLS、不改写流量，也不要求接入 SDK；HTTP(S)、WebSocket、SSH、SOCKS5 和私有 TCP 协议均可直接使用。
- **CONNECT 桥接：** `protocol: "socks5"` 接收标准 SOCKS5 CONNECT，`protocol: "http"` 接收 HTTP/1.1 CONNECT；两者向上游代理发送带可选 Basic Auth 的 HTTP/3 或 HTTP/2 CONNECT 请求；配置 H3 优先、H2 兜底时，可安全重试的 H3 故障会在同一决策期限内回退 H2。
- **高效转发**　Linux 上符合条件的 TCP→TCP 转发使用 Go 的 `splice(2)` 快速路径。macOS 大流量 TCP 转发按需借用较大缓冲区。CONNECT 隧道复用 32 KiB 缓冲区。
- **轻而可靠：** 单个 Go 二进制加一份 JSON 即可运行，同时内置严格配置校验、资源上限、访问控制、Prometheus 指标、优雅退出和跨平台发布。

## 30 秒启动

```bash
git clone https://github.com/cppla/moto.git
cd moto

# 校验配置，不监听端口
go run . --config config/setting.json --check-config

# 启动
go run . --config config/setting.json
```

配置路径优先级为 `--config`、`MOTO_CONFIG`、`config/setting.json`。Unix 下发送 `SIGHUP` 会校验并原子切换规则：旧连接继续使用旧规则，新连接只使用新规则；解析、校验或新端口绑定失败时继续运行原配置。最多允许 8 个旧 generation 同时排空，达到上限会拒绝下一次重载；generation 本身会等待全部旧连接结束，但退役时会立即关闭空闲 H2/H3 transport，承载活动 CONNECT 的 transport 也会在自己的最后一条 stream 结束时关闭，不会再被同代的无关长连接钉住。Windows、日志或 metrics 监听变更需要重启。收到 `SIGINT` 或 `SIGTERM` 后，Moto 停止接收新连接，并为现有连接保留最多 10 秒的优雅退出时间。

## 工作方式

```mermaid
flowchart LR
    C[Client] --> M[Moto]
    M -->|每条连接选择一个| W[当前 Target]
    M -. 故障切换 / 周期探索 .-> S[其他 Targets]
```

### SOCKS5 / HTTP CONNECT 上游协议工作方式

`mode` 先决定选哪个 target，`connectProxy.protocols` 再决定如何连接该 target。下列协议选择以每个新的 SOCKS5 或 HTTP CONNECT 为单位；已建立的隧道不会在 H3 和 H2 之间迁移，通常会继续使用原协议排空。严重退化且长期无数据推进的旧 H3 连接可能被关闭，由客户端重连。

#### `["h3", "h2"]`：H3 优先，H2 兜底

```mermaid
flowchart TD
    A[新 CONNECT] --> B{H3 目标或规则状态}
    B -->|正常| C[尝试 H3]
    B -->|冷却中或需要验证 H2 可达| D[直接尝试 H2]
    B -->|冷却到期，仅放行一个请求| P[尝试 H3 恢复连接]
    P -. 其他并发请求 .-> D
    C -->|成功| E[使用 H3]
    C -->|可安全回退的故障| D
    C -->|明确的上游拒绝| R[返回失败，不改试 H2]
    P -->|CONNECT 建立| V[进入数据面试运行]
    P -->|可安全回退的故障| D
    P -->|明确的上游拒绝| R
    V -->|真实流量持续健康| E
    V -->|退化或验证不足| J[进入或延长 H3 冷却]
    E -. 持续退化 .-> Q[平滑轮换到新的 H3 连接]
    Q -. 同一规则短时间再次退化 .-> D
    D --> G{H2 结果}
    G -->|CONNECT 成功| H[使用 H2]
    G -->|代理已响应但请求失败| F[返回失败]
    G -->|路径不可达| I[返回失败；不会长期锁死 H3]
    H -. 若确认 H3 路径故障 .-> J[进入或延长 H3 冷却]
    F -. 若 H2 证明可达且 H3 路径故障 .-> J
    J --> B
```

只有传输、超时或协议兼容性等可安全重试的故障才会改试 H2；明确的认证、访问控制或限流等上游响应会直接返回。检测到 H3 持续退化时会先平滑轮换到新的 H3 连接；如果同一规则的 H3 在短时间内再次被判定为持续退化，Moto 才会验证 H2，确认可达后让新连接统一绕过 H3。冷却到期只放行一个请求进行 H3 数据面试运行，只有真实流量持续健康后才恢复 H3 优先，其余并发仍走 H2；未通过则继续冷却。首次验证未能确认 H2 可达时，验证结束后会给 H3 一次重试机会，即使下一次请求相隔很久也一样。H3 本地容量不足时可就本次请求改试 H2，但不会因此触发冷却。

同一上游的 H2 回退请求持续重叠、一直无法确认 H2 可用时，从首次回退或上次重试算起，满 5 秒且没有正在建立的 H3 连接，Moto 会让下一个符合条件的新请求重试 H3。新加入的 H2 请求不会推迟重试，原有 H2 请求可以继续完成。如果此前有 H2 回退被取消，且 Boost 缓存的主线路明确失败，本轮等待期间还可额外放行一次 H3 尝试。这些重试仍受规则和已生效的冷却限制。

一条 Boost 规则同时使用纯 H3 和混合线路时，规则冷却期间优先走可用的 H2，恢复时优先验证混合线路。如果混合线路仍在冷却，其他可用的 H2 线路可以先恢复。纯 H3 线路的预热探测不会抢占这个机会。若其他线路均不可用，仍允许使用纯 H3 线路。

试运行最长观察 90 秒。多条规则共用上游时，即使连接轮换使旧隧道停止采样，也会从观察期结束时开始计算下一轮冷却。迟到的数据或旧隧道关闭不会改变新一轮验证结果。

H3 轮换不会迁移已有连接。新连接在握手前或握手中超时时，后续请求可以在轮换退避期间继续使用仍可用的旧连接。恢复探测新建的连接也会沿用已探明的并发流上限。普通退化让旧连接自然结束；严重退化且长期无数据推进时，旧连接可能被关闭并由客户端重连。此模式适合默认生产使用：正常时优先 H3，UDP/QUIC 路径异常时仍可使用 H2。

#### `["h2", "h3"]` 默认优先 H2，连续超时后短暂优先 H3

Moto 默认先试 H2。若 H2 建连超时，且同一次请求改试 H3 后成功，Moto 就为该规则和上游记一次。5 秒内连续记满两次，接下来 5 秒的新请求就优先尝试 H3。重叠请求只计一次。H2 建连成功会清除前一次记录。请求取消、连接池容量不足和明确的 HTTP 响应都不计为超时。

H3 成功不会延长这 5 秒。到期后，下一个请求重新先试 H2，无需额外探测。优先期间若 H3 建连失败，Moto 会提前恢复 H2 优先。当前请求只有遇到可重试的错误时才会在剩余时间内改试 H2。已有的 H3 冷却和退化限制仍然生效。若 UDP 在切换后突然不通，首个受影响的请求可能要等 H3 超时才能回到 H2。

#### `["h3"]`：仅使用 H3

```mermaid
flowchart LR
    A[新 CONNECT] --> B[尝试 H3]
    B -->|成功| C[使用 H3]
    C -. 持续退化 .-> H[平滑轮换到新的 H3 连接]
    H --> C
    H -. 旧连接严重退化且长期无数据推进 .-> J[关闭旧连接并由客户端重连]
    B -->|失败| D[当前 Target 失败]
    D --> E{选路仍有候选 Target}
    E -->|是| F[按 mode 尝试下一候选]
    F --> B
    E -->|否| G[返回失败]
    D -.-> I[无 H2 回退，无跨协议冷却或恢复验证]
```

H3 失败不会因缺少 H2 而将该协议长期锁死，后续新请求仍可尝试 H3。H3 退化检测、H3 到新 H3 的平滑轮换及严重停滞保护仍然生效。适合验证 H3/UDP 路径，或确定网络始终可用 H3 的环境。

#### `["h2"]`：仅使用 H2

```mermaid
flowchart LR
    A[新 CONNECT] --> B[尝试 H2]
    B -->|成功| C[使用 H2]
    B -->|失败| D[当前 Target 失败]
    D --> E{选路仍有候选 Target}
    E -->|是| F[按 mode 尝试下一候选]
    F --> B
    E -->|否| G[返回失败]
    D -.-> H[无 H3 尝试、冷却或半开]
```

适合 UDP/QUIC 被限制、H3 路径长期不稳定，或明确优先使用 TCP/TLS 路径的环境。

## 运行模式

| 模式 | 行为 |
| --- | --- |
| `normal` | 按配置顺序连接目标，直到成功 |
| `regex` | 在最多 4 KiB 的客户端首包中匹配规则，再转发完整字节流 |
| `boost` | 按线路质量竞速候选目标，缓存胜出线路并定期探索；可选延迟备用拨号 |
| `roundrobin` | 按规则独立轮询；单个目标失败时回退到竞速选择 |
| `tls` | 解析 ClientHello 的 SNI/ALPN 选路，再原样转发 TLS 字节流 |

`mode` 只决定如何在 targets 之间选路；监听协议由 `protocol` 独立决定。`normal`、`boost` 和 `roundrobin` 都可用于 SOCKS5 / HTTP → H2/H3 CONNECT。

<details>
<summary><strong>选路与可靠性</strong></summary>

Moto 综合连接质量、近期结果和主动健康状态选择线路，并自动隔离、恢复异常上游。`boost` 与可选 `hedge` 用于降低连接建立的尾延迟，同时保持有界并发，避免故障放大。

SOCKS5 / HTTP CONNECT 的 `boost` 根据近期建连耗时和健康状态选择候选，复用可用的赢家缓存，并通过竞速、备选探索和恢复探测适应线路变化。线路变化只影响新连接，不迁移已有隧道；建连更快不等于下载带宽更高。

预热仅适用于确认能够安全复用空闲连接的 TCP 上游。Moto 对前台拨号、后台维护和健康探测实施独立资源限制，以在高并发或上游故障时保护进程稳定性。

</details>

<details>
<summary><strong>首包正则示例与限制</strong></summary>

| 协议 | JSON 中的正则表达式 |
| --- | --- |
| HTTP | `^(GET|POST|HEAD|DELETE|PUT|PATCH|CONNECT|OPTIONS|TRACE) ` |
| TLS | `^\\x16\\x03` |
| RDP | `^\\x03\\x00\\x00` |
| SOCKS5 | `^\\x05` |

TCP 是字节流，不保证一次读取就是完整数据包。Moto 会增量读取并在任一规则匹配后停止分类。`regex` 只适合客户端先发送数据的协议；常见 SSH 客户端会等待服务端 banner，VNC、FTP、MySQL 也是服务端先握手，这些协议应使用 `normal`、`boost` 或 `roundrobin` 直接转发。

</details>

## 配置

```json
{
  "log": {
    "level": "info",
    "path": ""
  },
  "metrics": {
    "enabled": true,
    "listen": "127.0.0.1:9090"
  },
  "rules": [
    {
      "name": "web",
      "listen": "127.0.0.1:8080",
      "mode": "boost",
      "prewarm": false,
      "timeout": 3000,
      "hedge": {
        "minDelay": 25,
        "maxDelay": 250
      },
      "allowlist": ["127.0.0.0/8", "::1/128"],
      "targets": [
        { "address": "server-a.example.com:443" },
        { "address": "server-b.example.com:443" }
      ]
    }
  ]
}
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `mode` | 无 | `normal`、`regex`、`boost`、`roundrobin` 或 `tls` |
| `protocol` | `tcp` | `tcp` 为透明字节流；`socks5` / `http` 分别解析 SOCKS5 / HTTP/1.1 CONNECT，并使用 target 的 `connectProxy` |
| `timeout` | `regex` 为 500 ms；其余为 3 s | 拨号或首包决策期限，不限制已建立连接的寿命 |
| `prewarm` | `false` | 仅在上游允许业务握手前保持空闲 TCP 时启用 |
| `hedge` | 关闭 | 仅用于至少两个唯一目标的 `boost`；空对象默认延迟范围 25–250 ms，且 `maxDelay` 必须小于规则 `timeout` |
| `healthCheck` | 关闭 | 可选 TCP 或明文 HTTP 主动探测，达到阈值后暂时排除目标 |
| `proxyProtocol` | 关闭 | 从可信 CIDR 接收 PROXY v1/v2，或向上游发送 v1/v2 |
| `allowlist` | 空 | CIDR 来源白名单；空值允许所有有效地址，CONNECT 入站使用非 loopback 监听时必须显式配置非空白名单 |
| `blacklist` | 空 | 兼容旧配置的精确 IP 拒绝表 |
| `maxConnections` | `4096` | 单规则连接上限 |
| `maxConnectionsPerIP` | `256` | 单 IP、单规则连接上限 |
| `metrics` | 关闭 | 启用时默认监听 `127.0.0.1:9090` |

### SOCKS5 → HTTP/3/HTTP/2 CONNECT

SOCKS5 到 H3/H2 CONNECT 的完整规则已经整合到 [config/setting.json](config/setting.json)。部署前请替换每个 target 中的上游代理用户名和密码：

```json
{
  "name": "智能加速（SOCKS5 → H3/H2 CONNECT）",
  "listen": "127.0.0.1:9005",
  "mode": "boost",
  "protocol": "socks5",
  "prewarm": false,
  "timeout": 3000,
  "hedge": { "minDelay": 25, "maxDelay": 250 },
  "healthCheck": { "type": "tcp", "interval": 10000, "timeout": 2000 },
  "allowlist": ["127.0.0.0/8", "::1/128"],
  "targets": [
    {
      "address": "proxy-a.example.com:443",
      "connectProxy": {
        "protocols": ["h3", "h2"],
        "serverName": "proxy-a.example.com",
        "basicAuth": {
          "username": "YOUR_PROXY_USER",
          "password": "YOUR_PROXY_PASSWORD"
        }
      }
    },
    {
      "address": "proxy-b.example.com:443",
      "connectProxy": {
        "protocols": ["h3", "h2"],
        "serverName": "proxy-b.example.com",
        "basicAuth": {
          "username": "YOUR_PROXY_USER",
          "password": "YOUR_PROXY_PASSWORD"
        }
      }
    }
  ]
}
```

`protocols` 设置默认尝试顺序。配置双协议时，Moto 会根据建连结果和 H3 健康状态临时调整顺序。连接复用、自动故障切换、持续退化冷却、数据面恢复验证和自适应选路均由程序管理，无需额外调节。Moto 始终校验证书与 `serverName`，上游拒绝也不会被误报为 SOCKS 成功。

每个入站 CONNECT 最多尝试两个上游目标。若 H3 连接池已满，且这个目标还没实际发起任何协议连接，就不占用尝试次数。Boost 重新选路时，如果有可用的备用线路，会为回退预留剩余建连时间的四分之一，避免单独执行的恢复探测耗尽时间。

同一目标的多个协议共用剩余建连时间。假设开始拨号时还剩 2000 毫秒，按 `["h2", "h3"]` 尝试时 H2 最多先用约 1000 毫秒。如果 H2 在 200 毫秒后遇到可重试的错误，H3 还可以使用约 1800 毫秒。若单目标冷启动时两个协议经常连续超时，可先对比单协议建连耗时，再评估是否增加规则的 `timeout`。增加时限也可能延后故障回退。已建立隧道的存续时间不受这个时限限制。

HTTP/2 使用保守的协议级 PING 健康检测，识别并释放失联连接，后续请求可重新建连。健康的空闲隧道不会仅因没有业务流量而被关闭；失效连接上的已有隧道需要客户端重新连接。

复用旧连接时，Moto 会区分目标站响应慢和上游连接失联。普通 H3 CONNECT 写完请求头后至少等待 900 毫秒并超时，期间同一条 QUIC 连接从本次尝试开始至少发出两个包、一个包也没收到，且连接池允许替换时，后续请求会避开它，已有隧道可以继续使用。收到 QUIC 确认包就不会触发这项处理。

按 H2、H3 顺序尝试同一个上游时，若复用的 H2 也在写完请求头至少 900 毫秒后超时，取消流时的 PING 仍未获确认，且本次 H3 回退满足上述失联条件，后续请求会暂时避开这条 H2 连接。收到 PING 确认、响应头或数据后即可恢复复用。这项处理不额外发探测包，不重放超时请求，也不缩短原来的建连时限。

短暂断网可能使一批并发 CONNECT 同时超时，所有线路都进入首次冷却。如果某条线路的连续超时来自同一轮 H2 流重置，H3 回退也都超时，且冷却开始后原 H2 连接重新收到 PING 确认、响应头或数据，`boost` 可以让一个新请求提前试用这条连接。前提是距最早的正常恢复时间还留有完整的规则超时预算。提前尝试只使用原连接，不新拨号，不回退 H3，失败也不延长原冷却。

例如规则超时为 2000 毫秒时，提前尝试最多用 1000 毫秒。没有其他可用线路的并发请求可以在自己的时限内等候结果，最多等规则超时的四分之一，且不超过 500 毫秒。恢复后各请求独立建立隧道。旧连接没有回包时仍按原计划恢复。热重载创建新连接池时，配置未变的规则保留原冷却时间，旧连接的回包不会触发新池提前尝试。

SOCKS5 和 HTTP CONNECT 模式使用独立的协议连接管理，因此必须保持 `prewarm: false`，也不能与 `regex`、`tls`、HTTP health check 或 PROXY protocol 组合。Basic Auth 凭据存放在 JSON 中，应严格限制配置文件权限。Moto 会在启动前校验配置，无效配置不会投入运行。

### HTTP/1.1 CONNECT → HTTP/3/HTTP/2 CONNECT

`protocol: "http"` 提供本地 HTTP/1.1 CONNECT 入口，可用于通过 HTTP 代理访问 HTTPS 的客户端。它只支持 CONNECT 隧道，不支持普通 HTTP GET 等正向代理请求。建立隧道后，目标 HTTPS 的 TLS 流量保持加密，Moto 不解密目标网站内容。

以下规则放入 `rules` 数组即可；上游地址和认证信息按实际环境填写，`connectProxy`、选路模式和 H3/H2 回退与 SOCKS5 入口一致：

```json
{
  "name": "HTTP to H3/H2",
  "listen": "127.0.0.1:9006",
  "mode": "normal",
  "protocol": "http",
  "prewarm": false,
  "timeout": 3000,
  "allowlist": ["127.0.0.0/8", "::1/128"],
  "targets": [{
    "address": "proxy.example.com:443",
    "connectProxy": {
      "protocols": ["h3", "h2"],
      "serverName": "proxy.example.com",
      "basicAuth": {
        "username": "YOUR_PROXY_USER",
        "password": "YOUR_PROXY_PASSWORD"
      }
    }
  }]
}
```

```bash
curl --proxy http://127.0.0.1:9006 https://example.com
HTTPS_PROXY=http://127.0.0.1:9006 curl https://example.com
```

HTTP 入站不提供用户名/密码认证；`connectProxy.basicAuth` 仅用于 Moto 向上游代理认证。建议保持本地监听；非 loopback 监听必须配置明确的来源 `allowlist`，并配合防火墙限制访问，避免成为开放代理。

### Chrome 风格连接

SOCKS5 和 HTTP CONNECT 入口的 H2/H3 上游固定启用 Chrome 风格兼容模板，无需配置开关。旧配置中的 `browserProfile` 和 `userAgent` 字段均需删除，否则严格配置校验会拒绝启动。

H2 对齐 TLS 握手及部分 HTTP/2 协议特征；H3 对齐 QUIC/TLS 握手特征，**尚未对齐 HTTP/3 SETTINGS 和 QPACK 动态压缩行为**。这不是完整浏览器，也不保证流量不可识别；不会关闭证书校验或隐藏上游可见的 CONNECT 请求。模板随 Moto 版本固定，不代表自动跟随最新 Chrome。

上游 CONNECT 请求始终使用内置 Chrome User-Agent，不提供自定义或覆盖配置。升级后建议先验证自己的上游兼容性。

<details>
<summary><strong>TLS、健康检查与 PROXY protocol 示例</strong></summary>

```json
{
  "name": "tls-edge",
  "listen": "127.0.0.1:8443",
  "mode": "tls",
  "timeout": 3000,
  "healthCheck": {
    "type": "tcp",
    "interval": 10000,
    "timeout": 2000,
    "failureThreshold": 3,
    "successThreshold": 2
  },
  "proxyProtocol": {
    "accept": true,
    "trustedCIDRs": ["127.0.0.0/8"],
    "send": "v2"
  },
  "targets": [
    {
      "address": "127.0.0.1:9443",
      "serverNames": ["api.example.com", "*.edge.example.com"],
      "alpn": ["h2", "http/1.1"]
    },
    { "address": "127.0.0.1:9444" }
  ]
}
```

`tls` 不解密流量；`serverNames` 支持精确名称和单标签 `*.` 通配符，`alpn` 为精确匹配，未配置匹配条件的目标是 fallback。

`healthCheck` 的时长单位均为毫秒：`interval` 默认 10 秒、范围 250 毫秒到 10 分钟；`timeout` 默认取 2 秒与 interval 的较小值、范围 50 毫秒到 30 秒且不得超过 interval；失败/恢复阈值默认 3/2，范围均为 1–20。HTTP 检查的 `path` 默认 `/`、只接受最长 2 KiB 的 origin-form，状态码默认接受 200–399，可配置在 100–599 内；不跟随重定向。单份配置最多启用 1,024 个 rule-target 检查任务，进程同时探测不超过 32 个目标。

TCP 检查在发现目标恢复后会提前进行第二次确认，但仍须满足配置的连续成功次数；确认失败则恢复正常检查间隔。TCP 恢复只表示该入口可达，不代表 H3 或最终目标连接已恢复。

`trustedCIDRs` 只校验直连 Moto 的上一跳；`proxyProtocol.accept: true` 要求可信上一跳的每条连接都以完整、合法的 PROXY v1/v2 头开始，非可信来源、缺失或畸形头都会被拒绝。`send` 可为 `v1` 或 `v2`；启用 outbound PROXY 时不能同时启用 `prewarm`，因为建池时还不知道客户端地址。

</details>

## 安全与可观测

- 示例配置只监听 `127.0.0.1` 并关闭预热，但各模式已启用 TCP 健康检查；启动后仍会周期连接配置的外部目标，部署前必须替换为自己的上游。
- 进程最多同时处理 4,096 条客户端连接；若监听公网地址，应同时配置精确 `allowlist`，并使用防火墙或安全组限制来源。
- 默认 TCP 规则是透明转发器；SOCKS5 / HTTP CONNECT bridge 会解析握手并终止到上游 proxy 的 TLS/QUIC，但不解密隧道内的最终 TLS。这些模式都不替代应用认证或网络访问控制；观测端点只能监听数字形式的 loopback 地址。

```bash
curl -fsS http://127.0.0.1:9090/healthz
curl -fsS http://127.0.0.1:9090/readyz
curl -fsS http://127.0.0.1:9090/metrics
```

`healthz` 表示进程可响应，`readyz` 表示服务已准备接收流量。Prometheus 指标覆盖进程资源、连接、流量、路由健康和 CONNECT 运行状态，包括 CONNECT 建立耗时分布、H2 物理握手及健康 PING 失败（含超时），并限制标签范围，避免暴露客户端请求信息。H3 日志区分物理连接关闭原因，并保留最近一次恢复验证结果；指标按固定类别统计，不记录对端原始错误文本或认证信息。

Python3 可直接观察当前实际传输使用的 H2/H3 协议、上游线路、活动隧道、瞬时/平均速率和流量占比，并区分主动健康检查的恢复确认与线路冷却、半开状态；H3 线路还会显示 RTT、丢包、阻塞、轮换与恢复状态，以及最近恢复未通过的原因。脚本会过滤微量后台流量，并对主线路切换做连续采样确认：

```bash
python3 test/moto-route-watch.py
# 采样一次后退出
python3 test/moto-route-watch.py --once
# 供自动化处理
python3 test/moto-route-watch.py --json
```

真实线路连通性可用 `python3 test/connect_route_smoke.py --binary /path/to/moto --config /path/to/private.json --protocol h2` 检查，或将协议改为 `h3`。工具使用临时配置和有界流量，报告只显示目标索引；连通性检查不等于速度 A/B。

## WebSocket

Moto 在 TCP 层透明支持 `ws://` 和 `wss://`。HTTP Upgrade、TLS 握手和 WebSocket 帧不会被改写，已建立会话也不受规则 `timeout` 限制；通用四种模式均有 Upgrade、文本帧、Ping/Pong 和长连接端到端测试，`tls` 模式另有真实 ClientHello 分片与原字节重放测试。

上述零拷贝和透明 WebSocket 说明针对 `protocol: "tcp"`。SOCKS5 / HTTP CONNECT → H2/H3 需要 TLS/QUIC 加密和 HTTP DATA framing，不能使用 TCP→TCP 的 `splice(2)` 零拷贝路径。

长连接会持续占用连接额度，并在 Moto 关闭超过 10 秒后被强制断开。`regex` 只能检查明文 WS 握手前 4 KiB；WSS 的 Host 和路径已加密，但 `tls` 模式可按 SNI/ALPN 分流。WebSocket 规则建议保持 `prewarm: false`。

## 构建与验证

项目要求 Go 1.27.5 或更高的兼容版本。

```bash
# 完整本地门禁
make check

# 与 CI 等价，并交叉构建 Linux、macOS 和 Windows
make ci

# 生成带版本信息的当前平台二进制
make build
./bin/moto --version
```

常规构建使用 [go.mod](go.mod) 固定的 [cppla/quic-go](https://github.com/cppla/quic-go) 和 [cppla/utls](https://github.com/cppla/utls)。可用 `go version -m ./bin/moto` 核对这两个依赖的提交和校验和。

需要联调尚未发布的本地修改时，可将三个仓库放在同一父目录，或用 `QUIC_GO_DIR` 和 `UTLS_DIR` 指定目录。以下命令用临时模块文件编译当前工作区的修改，保持 `go.mod`、`go.sum` 和常规 `make build` 的依赖版本不变。

```bash
make test-local-forks
make build-local-forks
go version -m ./bin/moto-local
# Linux ARM64 联编输出到单独的文件
GOOS=linux GOARCH=arm64 make build-local-forks LOCAL_FORKS_OUT=bin/moto-local-linux-arm64
```

`make test-local-forks` 运行 Moto 的竞态测试。两个库本身的测试需分别在各自的仓库中执行。联编需要 POSIX shell。用 `go version -m` 查看两处本地路径替换，版本号以 `-local-forks` 结尾。

流式 CONNECT 专用的 HTTP/2 连接和 HTTP/3 连接均使用 15 MiB 的初始连接窗口和 6 MiB 的单流窗口。共享下载停读时会优先归还已读额度。连接额度完全用尽且没有可立即归还的额度时，允许一次增至 27 MiB。四条停读流各占满 6 MiB 后，其他流仍能共用 3 MiB。五条及以上停读流仍可能用尽窗口。该上限针对单条物理连接的流控额度，实际进程内存还取决于连接数和缓冲开销。

依赖安全检查同时覆盖实际代码的可达漏洞，以及分支依赖、内部复制代码对应的原始上游公告。`make dependency-boundary-check` 离线核对固定版本，`make upstream-vuln` 联网查询并保存证据；候选公告需要审查，不等同于已确认影响 Moto。维护方法见[依赖维护说明](docs/DEPENDENCY-MAINTENANCE.md)。

<details>
<summary><strong>Docker 与 systemd</strong></summary>

Docker 镜像默认以非 root `65532:65532` 运行，包含系统 CA bundle，并从 `/etc/moto/setting.json` 读取挂载的配置。含 Basic Auth 的配置不要直接用工作区里通常为 `0644` 的文件；Linux 上先建立仅 root 与容器运行组可读的独立副本。当前示例监听 `9001`–`9007`，无需低端口绑定权限：

```bash
sudo install -d -o root -g 65532 -m 0750 /etc/moto-container
sudo install -o root -g 65532 -m 0640 \
  config/setting.json /etc/moto-container/setting.json
# 用 sudoedit 替换 Basic Auth
sudoedit /etc/moto-container/setting.json
docker build -t moto:local .
docker run --rm --network host \
  --user 65532:65532 \
  --security-opt no-new-privileges:true \
  -v /etc/moto-container/setting.json:/etc/moto/setting.json:ro \
  moto:local
```

systemd unit 使用专用 `moto` 用户、只读系统目录和最小网络能力，`systemctl reload moto` 会发送 `SIGHUP`：

```bash
make build
getent group moto >/dev/null || sudo groupadd --system moto
id -u moto >/dev/null 2>&1 || sudo useradd --system --gid moto --home-dir /var/lib/moto --shell /usr/sbin/nologin moto
sudo install -m 0755 bin/moto /usr/local/bin/moto
sudo install -d -o root -g moto -m 0750 /etc/moto
sudo install -o root -g moto -m 0640 config/setting.json /etc/moto/setting.json
sudo install -m 0644 packaging/moto.service /etc/systemd/system/moto.service
sudo systemctl daemon-reload
sudo systemctl enable --now moto
```

</details>

CI 覆盖格式、模块完整性、测试、race、vet、staticcheck、可达漏洞、示例配置、真实 TLS H2/H3 CONNECT、Basic Auth、SOCKS5 回复时序、TLS/PROXY/热重载端到端测试和四种通用模式的本机闭环 smoke。推送 `v*` tag 会先通过完整门禁，再生成可复现的多平台压缩包、CycloneDX SBOM、SHA-256 校验文件和自动 release notes；归档内含二进制、README、LICENSE、示例配置和 systemd unit。各平台 SBOM 合并为一个 `moto_<版本>_sbom.zip` 附件，与四个平台安装包一同纳入 `SHA256SUMS` 校验；普通用户无需下载 SBOM。

<details>
<summary><strong>本地回归与性能采样</strong></summary>

`make routing-regression` 会在 race 检查下重复运行选路、赢家缓存及恢复回归，并保存测试清单、随机种子、原始结果和通过次数；空测试集、跳过或未完成的测试均不会通过。CI 在 Linux 和 macOS 上执行这项检查。需要重现测试顺序时使用 `make routing-regression REGRESSION_SEED=<报告中的种子>`；种子仅复现测试顺序，不保证复现线程调度。

完全本地的回归门禁不访问外网，会报告直连、启动初期（输出中保留名称 `cold`，但同一阶段后续请求会逐渐变热）和热态的成功吞吐与 p50/p95/p99，并采样 CPU、RSS、FD 和 goroutine。这是功能与回归 smoke，不是绝对容量结论：

```bash
python3 test/bench.py --self-contained --mode boost \
  --concurrency 50 --total 500 --warmup 50 \
  --min-success-rate 99 --save /tmp/moto-bench.json
```

大流量双向转发另有逐字节校验的直连/代理同负载基准；它会同时采样 CPU、RSS、FD，并可在 Linux 网络命名空间中加入延迟、抖动、丢包和带宽限制：

```bash
python3 test/bulk_relay_bench.py --direction both \
  --concurrency 4 --connections 8 \
  --bytes-per-direction 256MiB \
  --min-success-rate 100 --save /tmp/moto-bulk.json
```

正式 A/B 应至少重复 5 轮，在相同预热条件下交替默认顺序与 `--proxy-first`，报告中位数、离散程度和全部原始结果。自包含 fixture 与负载生成器共享 Python 进程，适合回归和相对对比；绝对容量测试应把客户端、Moto 和上游分离并绑定 CPU。

Linux 的 `splice` 每个转发方向会占用一根内核 pipe，因此一条双向连接除客户端、上游 socket 外还需要 4 个 pipe FD。按进程 4,096 条连接上限部署时，建议 `LimitNOFILE`/`ulimit -n` 至少为 65,536；随仓库提供的 systemd unit 已配置更高上限。高并发大流量测试应同时观察 FD、RSS 和内核 pipe 内存，而不只看吞吐。

SOCKS5 外部场景也可参数化运行：

```bash
python3 test/bench.py \
  --proxy-host 127.0.0.1 --proxy-port 9004 \
  --target-host www.baidu.com --target-port 80 \
  --concurrency 50 --total 500 \
  --min-success-rate 99
```

生产性能评估应同时记录直连基线、成功率、p50/p95/p99 和资源峰值，不能只比较单次最快延迟。

跨地域且有丢包的 Linux 链路可单独 A/B 测试 BBR 等拥塞控制算法，但它们是宿主机或网络命名空间级的全局策略。Moto 不会在进程内加载内核模块或修改 `sysctl`；上线前应使用与业务方向、RTT、丢包率和带宽相同的可回滚测试验证收益。

</details>

## 参考

- [better way for tcp relay](https://hostloc.com/thread-969397-1-1.html)
- [switcher](https://github.com/crabkun/switcher)
