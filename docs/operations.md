# 操作说明

快速使用见 [README](../README.md)，出口保护原理与边界见[架构说明](architecture.md)。

## 部署服务端

适用于提供 apt、systemd 和 nftables 的 Ubuntu 环境。主机需已建立 VPN，具备到客户端的回程路由，并能经 VPN 访问外网。运行脚本前应具备 Bash、Python 3、curl、iproute2 和 sudo/root 权限；隔离网络测试还使用 util-linux 的命名空间工具。

项目可放在任意目录。先编辑 [config.json](../config.json)：

| 字段 | 含义 |
| --- | --- |
| `listen_host` | 本机 IPv4 监听地址 |
| `advertise_host` | 客户端连接的代理 IPv4 地址或 DNS 名称 |
| `proxy_port` | HTTP 代理端口 |
| `health_port` | 回环健康检查端口 |
| `installer_port` | 签名策略服务端口 |
| `vpn_interface` | 允许代理使用的 VPN 出站接口 |
| `allowed_clients` | 允许访问代理及下载服务的来源 CIDR 列表 |
| `allow_public_clients` | 可选，默认 false；公网来源需显式开启，仍拒绝 /0 |
| `installer_enabled` | 可选，默认 false；是否启用 HTTP 签名策略及回执入口 |
| `dns_nameservers` | Squid 使用的 IPv4 DNS 服务器 |
| `test_url` | 客户端安装时验证的 HTTPS 地址 |
| `no_proxy` | 合并进客户端 `no_proxy` 的默认条目 |

配置顶层必须是 JSON 对象；地址、接口和测试 URL 必须是字符串，`allowed_clients`、`dns_nameservers`、`no_proxy` 必须是字符串数组。客户端网段会规范化并去重；测试 URL 必须使用 HTTPS，不能包含账号密码、空白或控制字符，端口须有效。`no_proxy` 条目在 Linux 客户端上按主机名后缀或地址/CIDR 匹配，含 `*` 或 `<local>` 的 Windows 通配写法不会被识别，因此配置校验会直接拒绝它们。

默认白名单只显式授权当前已知的编译服务器：`10.10.10.206/32`、`172.16.14.66/32`。新增客户端时应修改 `allowed_clients` 显式列出其地址或网段，不要直接放开整个 RFC1918。公网来源需显式开启，默认拒绝；`0.0.0.0/0`、`::/0` 始终被拒绝。若确需支持多个办公网段，使用类似下面的部署示例（不是默认策略，仍应按实际授权范围收窄）：

```json
"allowed_clients": ["10.10.10.0/24", "172.16.14.0/24"]
```

代理与签名策略服务目前共用这一份来源白名单；需要更细的区分时应单独评估。HTTP 下载入口默认关闭（`installer_enabled` 默认 false），需要签名策略同步及回执的部署应显式设置为 true；关闭时安装器会停用并禁用下载服务，UFW 也不再放行下载端口。

下载服务在每次请求时重新检查启用开关和来源白名单；关闭开关后即使进程尚未停止，也会拒绝下载。服务最多同时处理 32 个连接，超额连接直接关闭；单次套接字读写的空闲超时为 10 秒。

```bash
cd /path/to/vpn-proxy
sudo bash install.sh
```

安装器检查发行版 `squid.service` 是否正在运行；发现已有服务时退出，由管理员先处理迁移。Squid 和 nftables 分别检查并按需安装。安装器在创建账户或改动包之前先以只读方式检查专用路由表（默认表 240）及其策略路由规则是否被其他程序占用，发现冲突直接拒绝安装（不会先删除再创建）；`--validate` 阶段复查同一条件。安装器先校验并暂存配置，再保存部署快照（含策略路由状态），按需安装依赖、创建账户。暂存的 Squid/nftables 配置通过校验后，停止旧服务、替换运行文件、启用防火墙守护与代理，通过 HTTPS 检查后同步 UFW、启动下载与监控。部署和回滚共用互斥锁。普通失败自动尝试恢复本次部署前状态。

部署验收以上面的代理 HTTPS 就绪检查和下载服务检查为准；安装结束时启动一次健康检查，其结果只作记录和告警，失败不会回滚已经通过验收的部署（例如出口 IP 查询服务偶发不可用不应撤销正常部署）。后续运行状态由健康定时器周期性探测。

部署记录位于 `/var/lib/rk-vpn-proxy-deploy/`（0700）：`transactions/` 保留每次尝试的快照，`original/` 保存第一次成功托管部署之前的基线。升级旧部署时，这份基线就是升级前的版本。软件包、新增系统账户、运行日志不回退；磁盘故障、断电或 SIGKILL 需人工恢复。

UFW 活跃时同步来源和放行端口（HTTP 下载入口启用时含下载端口）。更新配置会清理旧规则；注释 `rk-vpn-proxy`、`rk-vpn-installer` 是项目保留标记，历史同标记规则也会纳入管理。已有相同选择条件的管理员规则不改归属，其他规则保留。UFW 关闭时只移除旧项目规则，不自动启用 UFW。

项目没有配置带宽或下载速率限制，实际吞吐量取决于 VPN、代理主机网络、目标站点及并发负载。

修改项目配置或程序后重新部署，安装器会更新运行副本和相关服务：

```bash
sudo bash install.sh
```

也支持 `sudo bash install.sh /path/to/config.json`。应修改配置源文件后重新部署，不直接修改 `build/` 下的生成文件。下载服务以 `rk-vpn-installer` 用户运行，程序路径固定在 `/usr/local/lib/rk-vpn-proxy/`，不依赖部署者的用户名、家目录或源码位置。

## 配置客户端

通过已认证的 Git/SSH 渠道取得完整客户端源码、核对发布版本及根公钥 PEM，安装 Python 和 cryptography。在可信 checkout 根目录保存独立核验的 `trusted-public.pem`，执行：

```bash
python3 client/mihomo-client.py service-install --profile-url http://172.16.14.233:8089/policy.json --public-key trusted-public.pem --configure-proxy
```

Windows 使用 `python.exe`。首次安装必须确认 Controller 已发布签名策略。不能通过明文 HTTP 获取并执行代码，也不能从该渠道取得初始根公钥。

生成的 Bash/PowerShell 包装器默认调用同一公共入口；缺少可信本地运行时或公钥直接失败。不再提供旧版持久直连代理安装行为。

Linux 会在新本地监听就绪后识别并移除旧安装器写入的完整固定 Bash 启动块，归档原 env.sh，保留其它启动文件内容及原备份；修改过的块需人工核对。已打开的终端需要重开。

Windows 已有历史 backup.json 时，先使用可信 checkout 生成的 `build/client-install.ps1 -Uninstall` 恢复用户环境及历史 WinINet 注册表备份，再执行新版安装。如果旧版曾修改机器级 WinHTTP，先由管理员按备份原文恢复实际原配置，再加 `-LegacyWinHttpRestored` 执行历史用户恢复；脚本不再自动 reset proxy 或猜测原配置。

受管服务停止或卸载时恢复用户代理日志，不会重新启用旧远程代理。Windows 当前用户默认 LAN、Bash 用户环境受管，机器级 WinHTTP、独立拨号、GNOME/KDE 及其他应用私有代理需单独核对。

## 运行维护

```bash
# 代理、防火墙和监控定时器
systemctl status rk-vpn-proxy.service rk-vpn-proxy-firewall.service rk-vpn-proxy-health.timer

# 健康检查结果和日志
systemctl status rk-vpn-proxy-health.service
systemctl show rk-vpn-proxy-health.service -p Result -p ExecMainStatus
journalctl -u rk-vpn-proxy-health.service -n 30 --no-pager

# 签名策略服务
systemctl status rk-vpn-proxy-installer.service

# 客户端统计（一键入口,见仓库 client-stats.sh）
sudo ./client-stats.sh          # 终端全屏实时面板,q 退出
sudo ./client-stats.sh web      # 浏览器弹框面板(服务方式,Ctrl-C 停止)
sudo ./client-stats.sh list     # 单次文本报表
sudo ./client-stats.sh json     # 单次 JSON

# 代理访问日志及出站规则
sudo tail -f /var/log/rk-vpn-proxy/access.log
sudo nft list table inet rk_vpn_proxy
```

健康检查是 oneshot 服务，成功执行完毕后显示 inactive 属正常情况，可结合 `Result`、`ExecMainStatus` 和 journal 判断最近执行结果。

代理日志位于 `/var/log/rk-vpn-proxy/`，每天轮转并保留 7 份。发行版的默认 Squid 单元在安装 Squid 包时被屏蔽，专用代理由 `rk-vpn-proxy.service` 管理。

需要重新加载出站规则及代理时：

```bash
sudo systemctl restart rk-vpn-proxy-firewall.service rk-vpn-proxy.service
```

### 客户端统计

`rk-vpn-proxy-client-stats`（源码 `scripts/client_stats.py`）汇总当前接入的客户端信息，全程只读、不产生流量：

- `ss` 读取代理端口上的已建立 TCP 连接：当前接入的客户端地址、各自持有的连接数。
- Squid 访问日志统计时间窗（默认 300 秒，`--window` 可调）：每客户端的请求数、流量、错误数、最后活跃时间。
- 客户端按 `allowed_clients` 网段归类；白名单外被拒绝的来源单独列出，便于发现误配。
- `--json` 输出机器可读结果，可用于监控脚本；源码树运行可用 `--config`/`--log` 指定路径。

**区分同一 IP 上的多个用户**（编译服务器场景）：配置 `"ident_lookup": true` 后，Squid 通过 RFC 1413 反查客户端机器的 ident 服务，日志记录发起连接的本地用户名，统计面板按 `用户@IP` 分别展示（如 `hcq@10.10.10.206`、`hjf@10.10.10.206`）。客户端机器需要运行 ident 守护进程：`sudo apt install oidentd`（默认配置即可， root 用户的连接会显示为 `root`）。未启用或客户端无 ident 服务时显示为 `-`，仍按 IP 聚合。

需要 root：普通用户看不到其他进程的套接字，也读不了 0750 的代理日志。

### 客户统计面板（Web UI）

统计采集针对 Squid access.log 使用逆向块读取，仅扫描最近请求窗口，
不再每 5 秒通过 `cat` 加载整个日志。直接运行源码树的
`client-stats.sh` 不会覆盖已部署的 `/usr/local/libexec/rk-vpn-proxy-client-stats`；
修改代码后仍需正式执行 `sudo bash install.sh` 才能更新 systemd 运行副本。

`stats_enabled` 默认开启（`stats_port` 默认 17898），安装后由 `rk-vpn-proxy-stats.service` 运行一个弹框式统计页面：打开即弹出居中对话框，每 5 秒自动刷新当前接入客户端、连接数与时间窗内的请求/流量/错误统计。

终端里直接弹出实时面板（无需浏览器和隧道，按 q 退出）：

```bash
sudo ./client-stats.sh
```

执行工作区的 `scripts/client_stats.py --tui`，不会覆盖已部署程序；正式服务仍使用 `sudo bash install.sh` 安装的运行副本。其他子命令：`web`（浏览器面板）、`list`（单次报表）、`json`（机器可读输出）。

```bash
# 面板只绑定主机的 127.0.0.1；通过 SSH 隧道在本地浏览器打开
ssh -L 17898:127.0.0.1:17898 <user>@<proxy-host>
# 然后访问 http://127.0.0.1:17898/
```

- 不监听外网地址、无需防火墙放行，统计信息默认仅服务器管理员可见；`stats_enabled=false` 可整体停用（停装 UFW 规则与服务）。
- 统计服务以专用账号 `rk-vpn-stats`（属组 `rk-vpn-proxy`）运行，不再需要 root：`ss` 免权限即可列出套接字，访问日志保持 `0640 rk-vpn-proxy:rk-vpn-proxy` 可读。手工排查时可用 `sudo -u rk-vpn-stats` 复现服务视角。
- 手动启动（源码树或临时检查）：`sudo /usr/local/libexec/rk-vpn-proxy-client-stats --serve [--bind 127.0.0.1 --port 17898]`。
- `GET /api/stats` 返回与 `--json` 相同的数据；页面与接口都只做读取，不改变代理状态。

### 本地启停控制（供 GMS 等消费方）

`install.sh` 会把版本 2 的固定动作控制处理器（start/stop/enable/disable/allow-add/allow-remove）安装为 `/usr/local/libexec/rk-vpn-proxy-control-handler`：`start` 先启防火墙再启代理，`stop` 只停代理、保留防火墙的断网保护。消费方（如 GMS Controller）只需用一个 socket 激活单元调用它，运行账号无需 sudo，也不必各自维护命令顺序：

```ini
# <consumer>-vpn-proxy-control.socket / @.service
[Socket]
ListenStream=/run/<consumer>-vpn-proxy-control.sock
SocketUser=<consumer-account>
SocketMode=0600
Accept=yes
[Service]
ExecStart=/usr/local/libexec/rk-vpn-proxy-control-handler
StandardInput=socket
StandardOutput=socket
```

不要为启停代理另行下发 `systemctl` 的免密 sudo 规则：那等于把代理和生产防护的启停权交给了任意能以该账号执行命令的场景。

### 带宽保护（可选，必须配置实测容量）

控制套接字 v2 增加 `bandwidth-set DOWN UP RESERVE CLIENT_DOWN CLIENT_UP CONNECTIONS`（整数 Mbps、保留百分比、连接数）及 `client-limit IP DOWN UP`（两个 0 恢复默认）。与原六动作共用部署锁。容量未知时不启用保护。更新策略会短暂重启防火墙及运行中的代理；失败恢复原配置，回滚失败停止代理。

内核 nftables 对代理端口的 LAN 双向 TCP 流量实施全局和每 IP 字节令牌桶上限，并限制新建并发连接；VPN 出口另按代理 UID 限制上传，其他 Controller 流量不受这些规则限制。独立健康检查端口不计入；通过正式代理端口的本机连接也受全局预算限制。此方案是丢包式 policing，非 HTB/CAKE 无损整形或严格公平队列；下载依赖 TCP 背压，已进入 VPN 的报文无法撤回。VPN 网卡统计包含所有使用该接口的业务，TCP_INFO 客户端速率是存活连接的估算下限，不能作为计费数据。先测量实际稳定容量再设置预算；不能保证上游 VPN 拥塞、UDP 或外部业务的延迟。

### 验证

```bash
python3 -m unittest discover -s tests -v
bash check-client.sh
bash tests/test_policy_routing.sh
bash tests/test_policy_routing_kernel.sh
sudo bash tests/test-killswitch.sh --systemd
```

`check-client.sh` 可传入代理 URL，分别检查 Google、Android 下载/源码站和 GitHub 的 CONNECT、TLS 验证和 HTTP 响应，并汇总退出状态。目标网站返回 400、403 等有效 HTTP 响应不直接视为代理失败；安装器的单个测试 URL 则要求 2xx/3xx。

`tests/test_policy_routing.sh` 用桩 `ip`/`nft`（无需 root）回归策略路由第二层的资源管理逻辑：优先级动态分配跳过系统已有规则（2/11/20 个客户端网段不冲突、不反超兜底规则）、部署前资源独占检查拒绝外来占用（含与其他设备同签名的 `metric 100` 默认路由，首次安装无部署记录时一律拒绝）、清理只删除本项目所有权签名的规则与路由、守护进程自愈被删规则并重排被挤到后面的兜底规则、修复持续失败时清除 `FIREWALL_ENFORCED` 标记、`--check` 校验规则与配置严格一致。评审门禁：外部服务复制本项目签名路由时拒装且不删；外部高优先级 `lookup main` 规则经内核路由解析被判定为保护失效；持久修复失败在 `RK_VPN_MANAGE_PROXY=1` 下停止代理、恢复后自动重启（含 nftables 表删除场景）。

`tests/test_policy_routing_kernel.sh` 在独立网络命名空间中使用真实 `ip` 和 `nft`，验证 `/32`、`/128` 主机选择器的内核输出、IPv4/IPv6 独立的规则优先级、VPN 接口消失后的不可达保护、外部优先级规则抢占时的实际路由校验及清理。无需修改主机账户；普通用户运行需要启用用户命名空间，也可用 `sudo bash tests/test_policy_routing_kernel.sh`。CI 在 Linux 集成任务中运行此测试。

`tests/test-killswitch.sh` 使用源码和临时配置，在独立网络命名空间启动真实 Squid，模拟 VPN 正常、掉线、恢复及专用规则损坏。它以 11 个客户端网段验证策略路由优先级的分配与顺序（客户端回程规则互不冲突且始终先于兜底规则），并验证代理 UID 在存在备用 IPv6 默认路由时没有任何 IPv6 出口（含删除 nftables 表之后）。`--systemd` 额外创建临时测试单元，并以高频请求执行两道零泄漏验收门禁（任何非零计数直接判失败）：门禁 1 为 VPN 正常掉线期间经备用网卡转发必须为零；门禁 2 为删除整个 nftables 表到代理被 systemd 停止期间仍必须为零（由第二层策略路由兜底）。测试还验证守护进程会在约 1 秒内自愈被删除的策略路由规则，以及 VPN 接口整体删除后以新地址、新网关重建时镜像路由自动恢复。门禁结论限于该隔离命名空间内的 IPv4 测试流量。结束时清理单元和临时文件。测试无需预先部署，首次测试可能创建代理系统用户；不会修改正式配置或操作真实 VPN。

`tests/test-deployment-drill.sh` 在真实 Ubuntu 系统（容器、VM 或 CI 运行器）上执行部署故障注入演练。脚本会移除软件包、改写 APT 源并故意中断服务，因此必须同时满足两个条件才会运行：显式设置 `DRILL_CONFIRM_DISPOSABLE=1` 表明这是一次性测试环境，且主机上没有已有 rk-vpn-proxy 部署。覆盖场景：

| 注入的故障 | 验证结果 |
| --- | --- |
| 专用路由表已存在其他服务的 `metric 100` 默认路由 | 首次安装拒绝占用并报出拒绝原因，外部路由原样保留 |
| 安装新版本时 Squid 配置错误 | 原服务自动恢复并保持可用 |
| 安装期间 apt 下载失败 | 不残留半成品部署，安装前状态保持一致（含 `squid.service` 屏蔽状态；注意 `apt-get remove squid` 自身会留下屏蔽） |
| 安装中途 SIGTERM | 自动恢复上一个部署 |
| 安装中途 SIGKILL（模拟断电） | 依据事务快照人工恢复成功 |
| 首次安装中途 SIGKILL（双层规则与 Squid 已就绪） | 人工恢复后无策略路由规则、专用路由表或 nftables 表残留 |
| 旧版代理运行中升级后回滚 | 旧版代理与其原有 nftables 表完整恢复，不受回滚破坏 |
| 关闭 HTTP 安装入口（`installer_enabled=false`） | 下载服务停用并禁用，UFW 不再放行下载端口，代理不受影响 |
| 完整回滚 | 文件、服务、专用 nftables 表、策略路由及项目 UFW 规则全部移除 |

可选环境变量：`DRILL_TEST_URL`、`DRILL_DNS`、`DRILL_UFW=1`（演练 UFW 活跃时的规则同步与回滚清理）。Docker 示例：

```bash
docker run --privileged -d --name vpn-proxy-drill ubuntu:24.04 bash -c \
  'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv && exec /sbin/init'
docker exec vpn-proxy-drill bash -c 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y squid nftables curl iproute2 ufw'
docker cp . vpn-proxy-drill:/opt/vpn-proxy
docker exec vpn-proxy-drill bash -c 'DRILL_CONFIRM_DISPOSABLE=1 DRILL_UFW=1 bash /opt/vpn-proxy/tests/test-deployment-drill.sh'
docker rm -f vpn-proxy-drill
```

GitHub Actions 运行语法、回归、生成一致性、Linux 隔离集成及 Windows PowerShell 5.1/7 检查，并在一次性运行器上执行上述真实部署演练（UFW 活跃路径需本地带 `DRILL_UFW=1` 演练）。基于 Mock 的部署恢复测试仍保留，用于快速回归。

### 停用与回滚

```bash
sudo bash rollback.sh
```

有 `original/` 基线时，回滚先停止项目服务，恢复原文件、项目 UFW 规则、代理 UID 策略路由、专用 nftables 表及服务启用/运行状态（包括发行版 Squid 的屏蔽状态），成功后归档基线。恢复是最后一个写入者：若基线来自正在运行的旧版代理，其原有 nftables 表和服务会按快照原样恢复，回滚不会在恢复之后再删除它们；本次部署新增的策略路由则按所有权签名移除并核对结果。恢复途中失败会保持代理停用并报错。没有基线的旧安装只停用项目服务、按所有权清理专用表和项目 UFW 规则，不猜测安装前的发行版服务状态。软件包、账户、日志及客户端配置保留。

需要人工恢复某次失败安装时，可先检查对应快照，再以 root 执行（不要与部署并行）：

```bash
sudo flock /run/lock/rk-vpn-proxy-deploy.lock python3 -B scripts/deployment.py restore /var/lib/rk-vpn-proxy-deploy/transactions/实际快照目录
```

客户端可恢复备份，或删除启动文件中的 `rk-vpn-proxy environment` 加载块，并在当前终端执行：

```bash
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
```


### 单客户端禁用 / 恢复（GMS 管理弹框）

安装新版后，会在 Squid 的 `allowed_clients` 之前执行 `disabled_clients` ACL。
只有已属于允许网段的**明确 IP**才能被单独禁用；已授权网段和防火墙 kill-switch 均保持不变。
禁用后会热加载 Squid 配置，阻止该地址的新请求；已建立的长连接可能直到结束才断开。
禁用清单持久保存在 root 管理的 `/etc/rk-vpn-proxy/disabled_clients.json`，升级部署时自动重新应用。

```bash
sudo /usr/local/libexec/rk-vpn-proxy-client-control disable 172.16.14.66
sudo /usr/local/libexec/rk-vpn-proxy-client-control enable 172.16.14.66
```

GMS Controller 的管理员二次验证后才可调用这些操作。只允许使用安装后的 root-owned
`/usr/local/libexec/rk-vpn-proxy-client-control`；不得为 GMS 进程赋予任意 `squid`、`systemctl`
或编辑 `/etc` 的权限。统一通过本地控制套接字调用，不授予 Controller sudo 权限；输入通过 GMS API、协议处理器及 helper 校验。

该开关以**源 IP**为粒度，NAT 后多个用户共享同一 IP 时会一起受影响；
不会断开设备 VPN、修改 Windows/Ubuntu 系统代理，也不能替代身份认证。

### 授权网段增删（GMS 管理弹框）

同一个 root-owned helper 还提供两个固定动作，用于增删 `allowed_clients`：

```bash
sudo /usr/local/libexec/rk-vpn-proxy-client-control allow-add 172.16.14.138
sudo /usr/local/libexec/rk-vpn-proxy-client-control allow-remove 172.16.14.138
```

传入单个 IP 时归一化为 `/32`（IPv6 为 `/128`），也可传入内网 CIDR。以下输入一律拒绝：
`0.0.0.0/0`、回环与未指定网段、包含出口探测地址（`8.8.8.8` / `2606:4700:4700::1111`）的网段、
以及未经 `allow_public_clients` 显式开启的公网网段；删除最后一个授权网段同样被拒绝。
重复添加与删除不存在的项不会静默成功。

该动作会从 `/etc/rk-vpn-proxy/config.json` 重新渲染 `squid.conf` 与 `runtime.env`，
重新套用 `disabled_clients` 禁用块，同步 UFW 规则，并按 `firewall → proxy` 的顺序重启
两个服务——逐客户端策略路由在防火墙启动时读入，热加载不足以生效。
**因此现有代理连接会中断数秒。** 任一步失败都会还原三份文件并再次尝试恢复服务，不会报告成功。
回滚中的 UFW 同步与重启属于尽力而为：失败只写入 journal，代理继续按已还原的规则为客户端服务；
只有当快照无法按原内容落盘（未校验的白名单绝不上线）或代理无法回到所需状态时才停止代理，并记录原因。
失败命令（ufw、Squid、systemd）自身的错误输出会截断后写入 journal，不会进入控制套接字的固定回复。

授权增删使用同一控制套接字，禁止 sudo 回退。

helper 依赖安装时一并部署的 `/usr/local/lib/rk-vpn-proxy/build-installer.py` 与
`templates/`（渲染）及 `/usr/local/libexec/rk-vpn-proxy-deployment`（UFW 同步）；
缺失时动作直接失败并提示重新运行 `install.sh`，不会退化为自行拼装的配置。

### VPN 出口带宽监控

统计服务每 5 秒读取配置的 VPN 网卡 RX/TX 字节计数，以单调时钟差分计算 bit/s；首次采样、网卡消失、重建或计数回退时返回未知/采样中，不以 0 冒充正常。可选配置 `vpn_download_mbps`、`vpn_upload_mbps`（Mbps，未设置时利用率未知）。统计包含网卡上的全部流量，不等于代理专用流量；访问日志流量仍是完成请求的时间窗累计。容量是人工配置参考值，不是限流，不执行测速或自动禁用。

控制协议每连接一行 ASCII（最多128字节），capabilities 返回 version=2 与动作列表；start/stop 成功返回 OK，其余四种返回 helper JSON。消费者使用 0600 socket、专用 root systemd 服务和最小可写目录。不要在事务中途因 HTTP 超时强行杀死 helper；结果不确定时刷新状态，不重放写操作。

运行 `sudo bash tests/test-bandwidth-kernel.sh`（仅可创建隔离网络命名空间的 Linux 测试机）验证真实 nft 规则、多个 TCP 客户端和不相关端口；部署锁由 tmpfiles 在重启时创建，GMS 特权服务仅需对该锁文件和必要配置目录可写。此测试不是生产 VPN 链路的稳定容量压测。

CPU 与内存来自 Squid 服务 cgroup v2（CPU 单核为 100%，多核可超过 100%），网络质量复用现有每分钟 HTTPS 健康探测的总耗时。它不是 ICMP RTT 或丢包率；探测失败、过期及不支持 cgroup v2 的主机显示未知，不增加独立流量采集进程。

专项补充：真实内核测试验证单 IP 三条并发连接可建立、第四条受阻，其他 IP 及非代理端口仍可连接。连接上限使用 conntrack 计数，已关闭连接可能在 conntrack 回收前暂时计入，不等同于精确 ESTABLISHED 计数。配置预校验失败不写入文件，应用失败恢复配置与运行时文件，恢复失败时停止代理；控制动作（包括启停）要求同一可信部署锁。

带宽生效状态由现有防火墙 watch 进程提供时间戳与策略摘要证明，统计服务只读取；配置已存在、systemd active 或旧快照均不等同于当前策略已生效。策略变化、证明过期或缺失时返回 unverified，不另启守护进程。


### Linux Mihomo 用户级服务（显式启用）

在已通过可信摘要完成 `install-core`、`prepare` 的客户端上，以普通用户（非 sudo）执行：

```bash
python3 client/mihomo-client.py service-install
systemctl --user status rk-vpn-mihomo.service
python3 client/mihomo-client.py service-stop
python3 client/mihomo-client.py service-start
python3 client/mihomo-client.py service-restart
python3 client/mihomo-client.py service-uninstall
```

服务由 systemd 用户管理器统一托管，登录时启动，异常退出自动重试（60 秒内最多 5 次），停止时清理整个服务控制组。每次启动前执行 Mihomo 配置检查。自定义 --root、--core 必须在所有生命周期操作中保持一致。卸载停止并禁用服务，仅删除本项目生成的单元，保留已验证配置及回退文件；不会修改其他用户的代理环境。用户管理器未运行时命令明确失败，不自动启用 linger 或申请 root 权限。配置 prepare 后仍需显式 restart，尚不代表策略已在运行进程中生效。本步骤尚未将旧安装器迁移至智能分流。

### 签名策略协议（首轮接入，显式配置）

Controller 安装 `python3-cryptography` 后，由管理员在 root 私有目录 `/var/lib/rk-vpn-proxy-deploy` 内生成并保存 Ed25519 私钥 `policy-signing.pem`（root 所有、0600），独立备份私钥及 `policy-version` 单调计数器；仅经可信渠道向客户端分发公钥 PEM。不可经未认证的安装器 HTTP 接口取得初始信任公钥。密钥就绪后通过现有 routing-set 发布操作（可选择当前模式）生成签名包，与配置同文件原子提交。现有访问控制下的 /policy.json 只读发布与当前配置匹配的签名包；不读取私钥。旧版 /mihomo.json 已退役，授权来源返回 410。

Linux / Windows 客户端从可信 checkout 使用同目录的 mihomo-client.py 与 policy_protocol.py，安装 Python cryptography 依赖后：

```bash
python client/mihomo-client.py prepare --profile-url http://CONTROLLER:8089/policy.json --public-key trusted-public.pem
````

同一协议校验签名、摘要、单调版本和同版本冲突；已签名注册后拒绝旧的摘要模式及手工回退，回退应由 Controller 发布更高版本。重复同版本允许修复中断的配置物化。当前仍需重启受管进程并单独验证生效；尚未实现周期自动更新、系统自动重启路径的签名一致性门禁、并发客户端更新序列化和密钥轮换，因此不可视为完整生产收口。

### 公共客户端运行时迁移

已通过可信公钥 prepare 的客户端持久化策略 URL。再次执行现有 service-install 将仅识别并替换本项目原有 Linux 用户单元；服务启动公共 Python run 运行时（Windows 可手动使用同一 run）。运行时持有跨平台独占目录锁，从已接受签名包离线恢复配置，默认每 300 秒同步策略，失败 5 至 300 秒指数退避；下载或验证失败不主动停止仍在运行的旧进程。策略成功准备后停止旧子进程并从独立配置快照启动。新版本启动失败不自动降级，交由服务管理器重试。手动 prepare、install-core、install-geodata 须先停止受管运行时。status 的 last_start_observation 仅为历史子进程启动及监听观测，不代表当前运行或远端可信生效证据。已部署旧版 systemd 单元需显式迁移；Windows 登录任务、强制结束时的子进程所有权、Geo 成组版本升级以及安装器仍待闭环。

Geo 数据存储已迁移为 `geo/<固定上游提交>` 目录：同一目录下两个文件全部校验通过才原子发布，已存在版本必须再次匹配固定摘要；旧客户端根目录中摘要一致的数据可迁移复用。公共运行时在校验与启动时选用同一版本目录。此处仅完成固定可信版本的成组存储，Controller 签名策略携带 Geo 更新元数据、动态版本升级及回收仍未接入。

### Windows 用户级生命周期

Windows 与 Linux 共用 service-install/start/stop/restart/uninstall 及 run 入口。Windows 适配器使用当前用户 SID 的交互式、Limited 权限登录任务，配置失败后最多 5 次系统级重启（间隔 1 分钟）。拒绝接管不同路径、所有者或非本项目任务。公共 run 在启动任何子进程前将自身纳入 Windows Job Object（KILL_ON_JOB_CLOSE），无法加入时拒绝启动；父进程被强制结束时系统关闭 Job 句柄并回收其子进程。任务注册不等于运行时就绪，当前仍需独立确认策略及代理配置。Windows 真实登录、任务停止与恢复验收尚待执行。

### 公共安装入口及可恢复用户代理设置

可信 checkout（须保留在稳定路径，含 windows_adapter.py、proxy_settings.py 和 policy_protocol.py）安装 Python cryptography 后，Linux/Windows 可共用 `python client/mihomo-client.py service-install --profile-url <签名策略URL> --public-key <独立可信公钥PEM> --configure-proxy`。可选 `--bootstrap-proxy` 仅用于可信固定内核/Geo 下载。旧模板默认委托本地可信运行时，不从明文 HTTP 引导执行客户端代码，不再创建历史远程代理配置。`--configure-proxy` 在服务启动观测后配置用户环境：Linux Bash 登录/交互启动文件（保留其他用户修改），Windows HKCU Environment（原值和类型恢复），先持久化事务日志。停止或卸载前恢复，独立用户修改冲突时保留日志并报错。重新启用代理需再次执行 service-install --configure-proxy。不会修改 WinINet、WinHTTP、GNOME/KDE 等系统代理；已有历史代理配置须先显式恢复，不自动接管。尚未实现异常掉电后的自动代理恢复、所有应用即时刷新及系统代理完整迁移。

现有特权控制协议新增 routing-domain-add/remove（每次一个合法域名后缀，最长 253 字符；仅该动作帧上限 280 字节），沿用同一部署锁、配置验证和签名发布事务。签名发布时在同一 config.json 保留最近 32 个版本及摘要元数据，非完整不可篡改审计档案；不支持任意旧版本自动回退或密钥轮换。

策略 schema 2 支持 root 签发的有界 release key 委托（epoch、first、last）和签名 Geo manifest（固定上游提交、两个文件摘要）。客户端保留原始可信 root 公钥，拒绝签名 schema 降级、epoch 回退、同版本任何内容冲突。Controller 可在 root 私有目录提供 policy-delegation.json 与 policy-release.pem；当前 root 私钥仍需在 Controller，离线根密钥拆分及紧急撤销尚待完善。管理员可在可信配置中维护 geo_manifest，现有 routing-set 发布签名版本。客户端按签名版本获取固定 GitHub 上游路径的成组数据，策略包变化（包括 Geo 或密钥变化而规则摘要不变）也会重新启动运行进程。旧数据版本暂不自动删除。

公共客户端首次签名注册生成 client-identity.pem 及 client-identity-public.pem，status 输出公钥指纹（原始 Ed25519 公钥 SHA-256）。管理员通过可信渠道核对指纹和公钥，并在 Controller config.json 的 client_identities 映射中登记指纹到 base64 PEM；不使用 IP 作为身份，不自动接受陌生公钥。已登记客户端每 60 秒向同一安装器服务 POST /policy/receipt 发送签名运行观测（版本、完整签名包摘要、单调序列、时间），重复序列、非当前版本和过期观测拒绝。Controller routing-get 提供已登记数量及 150 秒内当前版本观测数。此为经过身份认证的客户端自报监听观测，不是可信硬件证明或逐条路由规则验证。HTTP 不加密，勿传送私钥。尚需完善身份批准 UI、注销/重注册与端到端负载测试。

Windows 新版受管代理事务增加默认 LAN WinINet 原生连接设置（代理模式 flags、服务器、绕过及 PAC URL）的完整读回和恢复，保留已有环境变量日志；禁止机器级代理策略下修改，独立用户修改冲突时不覆盖。当前仅针对默认 LAN 当前用户设置，不修改单独拨号连接及机器级 WinHTTP；Linux 仍为 Bash 用户环境，未统一 GNOME/KDE。旧版 WinHTTP 备份与强制结束后的全局代理自动恢复仍需专项迁移。

委托签名发布支持 Controller 只保存 root-owned policy-root-public.pem、policy-delegation.json 与私有 policy-release.pem，不必部署根私钥。根私钥应保留在离线可信环境，由公共 policy_protocol.delegate 签发新 epoch 的有限版本范围证书。若仍使用旧 root 私钥路径，兼容直接签名；迁移后的客户端拒绝回退到旧 epoch。根公钥自身的紧急轮换仍需独立可信重新注册。身份注册表的密码学验证限制在实际回执路径，不影响隔离防火墙配置 CLI。

HTTP `/install.sh` 和 `/install.ps1` 已退役（授权来源返回 410），客户端只从可信渠道获取本地完整运行时。部署就绪门禁验证签名策略内容与配置一致，未签发时确认明确 404，并验证两个旧脚本端点均为 410。旧 `/mihomo.json` 同样退役（410）；旧摘要客户端必须先完成签名注册。Controller 仅渲染 squid.conf 和 runtime.env，部署事务中清理已知旧安装器及模板文件；本地可信 checkout 的安装和恢复包装器不受影响。回滚快照保留恢复能力。

公共客户端不再写入明文 config.previous.yaml 回退快照；旧文件不参与执行，也不会被盲目删除。恢复以已验证签名包为唯一来源。旧根目录 Geo 文件仅在成组数据校验通过且新版子进程监听启动后，删除与当前可信版本逐字节摘要一致的普通文件；不同摘要、符号链接以及未完成迁移的文件保留。旧版本目录回收不属于此清理步骤。
