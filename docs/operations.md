# 运维与监控

## 本地查看

无需监控平台，直接运行：

```sh
./ip-guard status  # 当前状态
./ip-guard events  # 本地事件
./ip-guard logs    # 运行日志
```

## 接口和状态

- `/healthz`：决策/通知工作线程与本地探测心跳，反映进程存活，不代表 DNS 自动切换可用。探测断网结果仍是有效的“完成一次检测”；同时查看返回的运行模式和自动切换状态。
- `/metrics`：Prometheus 指标；监听回环和配置的单个私网 IP。
- `/status`、`/events`、`/switch`、`/reconcile`、`/test-notification`：需要 `Authorization: Bearer <ADMIN_TOKEN>`，推荐通过 `./ip-guard` 操作。
- `/report`：已关闭，返回 410，旧 NAS 上报不会进入决策。

`/status` 的 `auto_switch` 提供 `available`、`state`、`message` 和 `reasons`（每项有稳定 `code` 与说明 `message`）。只看到容器 healthy、探测完成或 `dns_read_ok=1`，都不足以证明 DNS 能切换。

- **DNS 自动切换已启用**：真实模式、已确认写入意图、DNS 记录校验和当前安全条件均满足。仍需当前入口达到故障阈值才执行，不会为演示而切换。
- **模拟模式：故障时不会修改 DNS**：即使所有探测与凭据正常，也绝不会写入。
- **自动切换不可用**：检查 `reasons`；修复凭据或权限、唯一 DNS-only A 记录及候选内容、源地址映射或探测链路，或等待新鲜连续健康样本与冷却结束。未确认写入意图必须先人工核对 DNS，再 reconcile。

控制器不查询 Token 权限清单，也不通过“写回原值”或临时切换测试权限。故障条件满足后直接请求修改指定 DNS 记录，再读回确认。自动切换已启用表示运行模式与保护条件允许尝试切换，不表示已验证 Token 写权限；写入被拒绝、超时或读回不一致会记录失败/待确认事件。

SQLite 数据在 `deploy/controller/data/guard.db`，保存事件、通知重试、当前入口和切换时间。不要在有未确认 DNS 写入时删库；先确认实际 DNS，再运行 reconcile，重新等待健康样本与冷却。飞书和 Telegram 失败独立重试，日志不打印 Token 或 Webhook。

### 从 OCI 同步备用入口

适用于通过 `image` 部署控制器的 OCI Linux 实例。将实例单独加入 IAM 动态组，给实例身份授予 `inspect private-ips` 和 `read public-ips`。策略可限定区域，并分别限定 `ListPrivateIps` 和 `GetPublicIpByPrivateIpId`。更换备用线路时，先在 OCI 控制台将新公网 IP 绑定到 `SOURCE_IPS` 中已有的备用私网地址。

在服务器的独立 Python 环境安装 `deploy/controller/requirements-oci-sync.txt`，然后用该环境运行 `deploy/controller/sync-oci-ips.py --compose /path/to/compose.yaml`。默认只读，返回 `in_sync` 表示绑定一致，返回 `validated` 表示已验证变更。确认 IAM 和结果正常后，加 `--apply` 才会更新 `.env` 中的 `ENTRY_IPS`，并用现有镜像重新创建控制器。操作沿用 `SOURCE_IPS` 的顺序与现有数据卷。未完成绑定、活动入口有变化或探测未通过时，脚本退出并记录原因。

每分钟巡检可使用随仓库提供的 `systemd/oci-ip-guard-sync.*` 样例。将脚本和 SDK 依赖分别放在 `~/.local/share/oci-ip-guard-sync/` 和它的 `sdk/` 子目录，在 `~/.config/oci-ip-guard-sync/deploy.conf` 写入 `IP_GUARD_COMPOSE=/path/to/compose.yaml`，把两个单元复制到 `~/.config/systemd/user/`。执行 `systemctl --user daemon-reload` 后启用 `oci-ip-guard-sync.timer`。要在退出 SSH 后继续运行，需要该用户开启 lingering。用 `journalctl --user -u oci-ip-guard-sync.service` 查看同步结果，Grafana 会从现有 Prometheus 指标读取新入口。

单次目标失败保留在成功比例分母中；本地地址不存在、DNS 解析异常属于系统异常，整轮不参与决策。探测长时间未完成会触发本地心跳过期告警并禁止切换。默认两个海外 TCP 对照点是 1.1.1.1:443 和 8.8.8.8:443，使用默认出口。

## Prometheus / Grafana（可选）

本节可跳过。巡检、记录、通知与自动切换均不依赖这些服务；需要图表时再接入。服务提供 `/metrics` 供 Prometheus 主动采集，Grafana 读取 Prometheus 展示数据。

将 `monitoring/prometheus-job.yaml` 的 scrape job 合入已有 Prometheus，把目标替换为服务器私网 IP:8765。若主机防火墙拒绝 Docker 到宿主机访问，应仅放行监控网桥到所选私网监听地址的 TCP 8765，并按现有防火墙管理方式持久化；不要对公网放行。Docker host 模式不会提供 `controller` 或 `oci-ip-guard` 容器 DNS 别名。导入 `monitoring/dashboard.json`，其数据源 UID 默认为 `prometheus`，按已有环境调整。可选规则在 `monitoring/alerts.yaml`；已有 Grafana Telegram 联系点需要配置相应告警规则和路由。

使用 Grafana 转发到 Telegram 时，将 [`monitoring/grafana-telegram-template.tmpl`](../monitoring/grafana-telegram-template.tmpl) 的完整内容粘贴到 **Grafana → Alerting → Contact points → Telegram → Message**，将 **Parse mode** 设为 `HTML`，勾选 **Disable web page preview**（`disable_web_page_preview: true`）。模板也可用于其他服务的 `summary` 和 `description` 告警，支持通过 `dashboard_url` 注解添加看板链接。聚合通知过长时，消息会提示到 Grafana 查看其余告警。

看板顶部优先显示「DNS 自动切换实际状态」：绿色为已启用，橙色为模拟观察（不会修改 DNS），红色为不可用；无数据明确显示「无当前数据，不能判断」。另列控制器线程、有效探测、DNS 记录校验与阻止原因，避免把存活与容灾能力混淆。每个实例保留独立标签，多个控制器不要混合解读。

关键指标：

| 指标 | 含义 |
| --- | --- |
| `oci_guard_mode_live` / `oci_guard_mode_simulate` | 配置的实际运行模式，1 为是 |
| `oci_guard_auto_switch_available` | 当前所有自动切换前置条件已满足，1 为可用；不表示发生过切换 |
| `oci_guard_dns_record_ready` | 目标 DNS 记录读取与身份检查通过；不代表已验证 Token 写权限 |
| `oci_guard_auto_switch_blocked{reason="..."}` | 当前保护原因，1 为阻止；详细修复信息见 status |
| `oci_guard_worker_healthy` / `oci_guard_probe_worker_healthy` | 分别为控制器工作线程、探测线程心跳存活，与切换可用性分开 |
| `oci_guard_sample_valid` | 当前探测样本有效，不能单独证明 DNS 写入可用 |

原 `oci_guard_dry_run` 保留兼容；不能用它等于 0 就判断切换已启用。

看板还包括区域成功率、每地区连通性和延迟、当前 DNS IP、故障次数、切换事件、有效样本心跳及通知积压。成功率是目标计数比例；历史可用率是整轮达到健康阈值的比例。

为迁移旧看板暂时保留 `oci_guard_nas_online` 和 `oci_guard_nas_heartbeat_timestamp_seconds` 指标别名，含义已经变为本地探测，不表示仍有 NAS。

## 故障模拟（不触碰真实 DNS）

```sh
python3 -m unittest discover -s tests -v
```

测试使用模拟 Cloudflare 客户端验证：连续三轮低成功比例才切换、灰区重置连续次数、备用未达到阈值禁止切换、全故障/网络异常/源地址映射错误/数据过期不切换、冷却、不自动切回、DNS 写入不确定后禁止重试、重启状态恢复、通知独立重试、Dry Run 不写 DNS。真实探测用 `./ip-guard check`，它只输出样本，不提交决策。

## 从双机版迁移

先保存旧 SQLite 数据与私有 `.env`，配置源地址和区域目标，使用新镜像在 host 网络运行；复用 ADMIN_TOKEN、Cloudflare 和通知凭据。旧上报密钥不再使用。Prometheus 的抓取地址由容器别名改为主机私网地址。确认连续至少三轮采样、DNS 只读核验及通知正常后，停止 NAS 的 agent/relay 容器。不要直接在有业务的目录运行清理命令。

## 日志与更新

Docker 日志轮转为 3 × 10MB。SQLite 事件保留历史，按需求监控磁盘使用。更新前保存私有配置和数据库；拉取明确版本或本地重建镜像后运行 `./ip-guard start`。修改区域目标或阈值会重建容器，并重新累计连续次数。

## 通知结果怎么区分

普通入口故障告警只代表检测到故障，不代表 DNS 已修改。查看相应结果事件：

- `dns_switch`：原 IP → 新 IP，API 读回已确认；这是实际切换成功证据。
- `dry_run_switch`：检测到切换条件，但当前为模拟模式，DNS 未修改。
- `switch_blocked`：保护条件阻止本次新写入，说明具体原因；如果已有 pending，不能据此断定实际 DNS 未改变。
- `dns_write_failed`：DNS 写入失败或结果不确定。先查看当前记录和 pending 状态，不要盲目重试；请求超时不能保证服务端未执行。

飞书以交互卡片显示事件，Telegram 以 HTML 排版显示事件。两者都在页脚显示事件编号和本地时间，并通过事件队列独立重试。可在控制器的私有 `.env` 中设置 `NOTIFY_TIMEZONE`，支持 `Asia/Shanghai` 等时区名和 `+08:00` 等固定偏移。未设置或留空时使用有效的 `TZ`，否则默认使用 `Asia/Shanghai`。示例时间为 `2026-11-26 19:25:00 (+08:00)`。

Grafana 可使用 `monitoring/alerts.yaml` 的分类型规则和事件计数。原、新 IP 与详细结果见本地事件及直接渠道通知。计数告警按抓取周期计算，低频抓取可能漏掉瞬时增量。`TELEGRAM_VIA_GRAFANA=true` 标记外部渠道已配置，联系点和路由由 Grafana 管理。

模拟模式与切换不可用规则会主动暴露状态，避免长期误以为容灾生效。若有意长期模拟，可在监控平台对对应实例的模拟提醒设置静默；不要把自动切换不可用告警一并禁用。

## 切换后 Webhook（Post-Switch Hook）

在控制器的私有 `.env` 中配置以下变量，然后重建控制器容器。

- `SWITCH_HOOK_URL` 留空时禁用。接受 HTTPS。明文 HTTP 仅接受 `localhost`、`127.0.0.0/8`、RFC1918 或 `100.64.0.0/10` 中的 IPv4 地址。
- `SWITCH_HOOK_SECRET` 在设置 URL 时必填，至少 32 个字符，且不能以 `replace-` 开头。发送端与接收端使用同一个密钥。
- `SWITCH_HOOK_EVENTS` 留空时订阅 `dns_switch,external_dns_change`。可以填写其中一项，也可用逗号填写两项。

`dns_switch` 在 Cloudflare API 读回确认待处理切换后触发。`external_dns_change` 在控制器发现外部实际更改 DNS 时触发，模拟模式也能观察到这种变更。模拟切换、未确认的 DNS 写入、告警和 `./ip-guard test-notification` 均不会触发 Hook。

请求为 `POST`，使用 `Content-Type: application/json`。请求体含 `event_id`（SQLite 事件 ID）、`event`、`domain`、`from_ip`、`to_ip` 和 `ts`（事件时间，Unix 秒，可带小数）。示例请求体如下。

```json
{"domain":"edge.example.com","event":"dns_switch","event_id":42,"from_ip":"192.0.2.10","to_ip":"198.51.100.20","ts":1800000000.25}
```

`X-Guard-Timestamp` 是本次投递的 Unix 整秒时间。每次重试都使用当前时间重新签名，请求体的 `ts` 始终保留原事件发生时间。`X-Guard-Signature` 为 `sha256=` 加上 HMAC-SHA256 的十六进制摘要。密钥使用 UTF-8，签名输入为请求头时间戳的十进制字节、一个 ASCII 句点和未经重序列化的原始请求体，例如 `b"1800000600." + body`。接收端应比较签名、检查投递时间窗口，并按请求体的 `(ts, event_id)` 防止重复或乱序应用。

任意 2xx 代表投递成功。单次投递的 HTTP 超时为 20 秒。其他响应与网络错误会按指数退避重试，且不影响 DNS 决策及飞书、Telegram 投递。新 Hook 入队时会跳过尚未送达的旧 Hook。通过 `oci_guard_notification_configured`、`oci_guard_notification_pending` 和 `oci_guard_notification_retry_attempts` 的 `channel="switch_hook"` 序列观察配置、积压和重试。

## Tailscale `static-endpoints.json` 可选联动（实验性）

适用于与控制器同宿主机的 Linux `tailscaled`。先确认所有候选入口的 UDP 41641（或实际使用的端口）已通过 OCI 安全规则与主机防火墙，并配置对称回包的策略路由，让响应从接收入站流量的公网 IP 返回。用该版本的 `tailscaled --config=/etc/tailscale/static-endpoints.json` 加载现有配置文件，确保它是标准 JSON，包含 `version: "alpha0"` 和非空的 `staticEndpoints`。首个 `IP:port` 条目用于联动，其余字段和条目会保留。 [Tailscale 守护进程配置](https://tailscale.com/docs/reference/tailscaled) · [上游配置结构](https://github.com/tailscale/tailscale/blob/main/ipn/conf.go)

`staticEndpoints`（`alpha0`）和 `tailscale debug reload-config` 都是实验性上游接口，请先在目标版本上验证。接收器在同目录原子替换文件后尝试热重载，给异步端点刷新留出时间，再用 `tailscale status --json` 的 `Self.Endpoints` 或上游的 `Self.Addrs` 核验。热重载失败或未读到端点时，默认重启 `tailscaled` 并再次核验。用 `--no-fallback-restart` 可禁用重启。 [Tailscale 调试命令](https://github.com/tailscale/tailscale/blob/main/cmd/tailscale/cli/debug.go) · [端点状态的上游实现](https://github.com/tailscale/tailscale/blob/main/wgengine/magicsock/magicsock.go)

把共享密钥保存于仅 root 可读的 `/etc/oci-ip-guard/tailscale-hook.secret`（`0600`）。从仓库根目录安装脚本和 systemd 单元。

```sh
sudo install -D -m 0755 deploy/controller/tailscale-hook.py /usr/local/lib/oci-ip-guard/tailscale-hook.py
sudo install -m 0644 deploy/controller/systemd/oci-ip-guard-tailscale-hook.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now oci-ip-guard-tailscale-hook.service
```

控制器的 `SWITCH_HOOK_URL` 填 `http://127.0.0.1:8766/hook`。接收器仅在 `/hook` 接收已签名的请求，限制请求体最大 4096 字节。请求头的投递时间须在接收器当前时间的 ±300 秒内，请求体的事件时间最多可比接收器当前时间晚 300 秒。`/healthz` 用于检查接收进程存活。

按需通过 systemd 的 `ExecStart` 覆盖添加 `--env-file /path/to/controller/.env`，接收器会在每次请求时读取 `ENTRY_IPS`，可随 OCI 备用入口更新。也可使用 `--allowed-ips` 指定以逗号分隔的公网 IPv4。默认保留首个条目的端口，可用 `--endpoint-port` 覆盖。宿主机只需为同一个配置文件运行一个接收器实例。顺序记录保存在配置同目录的 `.static-endpoints.json.hook-state`，随配置保留。若更改配置目录，同时调整 unit 的 `ReadWritePaths` 和脚本的 `--config` 参数。

### 固定出口与多入口的 UDP 策略路由

`tailscaled` 监听所有 IPv4 地址时，主路由表可能让 UDP 回包选用固定出口私网 IP，造成入站和回包的公网 IP 不一致。可选的 `--route-table` 为 Tailscale UDP 源端口配置专用路由表，把回包和该端口的 STUN 流量引到当前入口对应的私网源 IP。功能默认关闭。

用 `sudo systemctl edit oci-ip-guard-tailscale-hook.service` 添加覆盖配置，将示例路径替换为控制器实际使用的 `.env`。

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /usr/local/lib/oci-ip-guard/tailscale-hook.py --secret-file /etc/oci-ip-guard/tailscale-hook.secret --env-file /path/to/controller/.env --route-table 200
```

按相同顺序填写 `ENTRY_IPS`（公网 IPv4）和 `SOURCE_IPS`（本机已分配的 RFC1918 IPv4），每列地址须唯一。若设有 `FIXED_EGRESS_PRIVATE_IP`，该地址不能出现在 `SOURCE_IPS`。表号可用 1–252，表 52 留给 Tailscale。为联动预留表和规则优先级，默认优先级为 5000，可用 `--route-pref` 修改。网关和网卡默认取主路由表的默认路由，也可用 `--route-gateway` 和 `--route-dev` 覆盖。

重启接收器后，它会在监听 Webhook 前按照文件里的首个端点恢复路由。启动失败时，systemd 会重试。收到切换事件后，接收器先同步路由规则，再写入端点并重载 Tailscale。端点已经一致时也会同步路由。

启用写入前，可以在同一配置文件上用另一个回环端口启动只读接收器。

```sh
sudo python3 /usr/local/lib/oci-ip-guard/tailscale-hook.py \
  --secret-file /etc/oci-ip-guard/tailscale-hook.secret --port 8767 --dry-run
```

如需预览策略路由，在该命令中同时添加 `--env-file /path/to/controller/.env --route-table 200`。响应会增加 `route_table` 和 `route_source_ip`，同时保持系统路由原状。

在另一终端输入当前入口和一个备用公网 IPv4，向只读接收器发送签名样例。若配置了允许列表，备用 IP 需在列表中。

```sh
read -r CURRENT_IP TARGET_IP
sudo python3 - "$CURRENT_IP" "$TARGET_IP" <<'PY'
import hashlib
import hmac
import json
from pathlib import Path
import sys
import time
from urllib.request import ProxyHandler, Request, build_opener

body = json.dumps(dict(event_id=1, event='dns_switch', domain='edge.example.com',
                       from_ip=sys.argv[1], to_ip=sys.argv[2], ts=time.time())).encode()
timestamp = int(time.time())
secret = Path('/etc/oci-ip-guard/tailscale-hook.secret').read_bytes().rstrip(b'\r\n')
signed = hmac.new(secret, f'{timestamp}.'.encode() + body, hashlib.sha256).hexdigest()
request = Request('http://127.0.0.1:8767/hook', data=body, headers={
    'Content-Type': 'application/json',
    'X-Guard-Timestamp': str(timestamp),
    'X-Guard-Signature': 'sha256=' + signed,
})
with build_opener(ProxyHandler({})).open(request, timeout=8) as response:
    print(response.read().decode())
PY
```

预期返回 `dry_run` 和原、新端点，配置、顺序记录和守护进程均保持原状。核验失败时接收器返回 500 并保留待核验状态，后续重试会重新读回。如果反复核验失败，可查看 `journalctl -u oci-ip-guard-tailscale-hook.service`，核对当前 DNS、配置文件及 Tailscale 实际端点。
