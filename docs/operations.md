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
| `installer_port` | 安装脚本下载端口 |
| `vpn_interface` | 允许代理使用的 VPN 出站接口 |
| `allowed_clients` | 允许访问代理及下载服务的来源 CIDR 列表 |
| `allow_public_clients` | 可选，默认 false；公网来源需显式开启，仍拒绝 /0 |
| `installer_enabled` | 可选，默认 false；是否启用 HTTP 安装脚本下载入口 |
| `dns_nameservers` | Squid 使用的 IPv4 DNS 服务器 |
| `test_url` | 客户端安装时验证的 HTTPS 地址 |
| `no_proxy` | 合并进客户端 `no_proxy` 的默认条目 |

配置顶层必须是 JSON 对象；地址、接口和测试 URL 必须是字符串，`allowed_clients`、`dns_nameservers`、`no_proxy` 必须是字符串数组。客户端网段会规范化并去重；测试 URL 必须使用 HTTPS，不能包含账号密码、空白或控制字符，端口须有效。`no_proxy` 条目在 Linux 客户端上按主机名后缀或地址/CIDR 匹配，含 `*` 或 `<local>` 的 Windows 通配写法不会被识别，因此配置校验会直接拒绝它们。

默认白名单只显式授权当前已知的编译服务器：`10.10.10.206/32`、`172.16.14.66/32`。新增客户端时应修改 `allowed_clients` 显式列出其地址或网段，不要直接放开整个 RFC1918。公网来源需显式开启，默认拒绝；`0.0.0.0/0`、`::/0` 始终被拒绝。若确需支持多个办公网段，使用类似下面的部署示例（不是默认策略，仍应按实际授权范围收窄）：

```json
"allowed_clients": ["10.10.10.0/24", "172.16.14.0/24"]
```

代理与安装脚本下载服务目前共用这一份来源白名单；需要更细的区分时应单独评估。HTTP 下载入口默认关闭（`installer_enabled` 默认 false），需要一键安装的部署应显式设置为 true；关闭时安装器会停用并禁用下载服务，UFW 也不再放行下载端口。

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

### Linux / Bash

在需要代理的机器上，用实际使用的用户打开 Bash，执行：

```bash
tmp=$(mktemp)
if curl --noproxy '*' -fsSL http://172.16.14.233:8089/install.sh -o "$tmp"; then
    source "$tmp"
    result=$?
else
    echo '下载安装脚本失败' >&2
    result=1
fi
rm -f -- "$tmp"
test "$result" -eq 0
```

先下载到临时文件并确认成功，再加载执行。下载失败时整段命令返回非零，不会把下载子进程的退出码误判为安装成功，也便于保留错误信息和记录安装日志。该命令中的主机和端口应与实际下载服务一致。安装器先验证代理的 CONNECT 隧道和目标 HTTPS 响应，成功后备份该用户配置，写入环境文件并加载，最后执行 Google HEAD 测试。连接超时为 20 秒，单次请求最长 45 秒，临时错误最多重试 2 次。

需要覆盖代理地址时，把上面代码块中的 `source` 行改为传入第一个参数：

```bash
source "$tmp" http://proxy.example.internal:7897
```

也支持 `RK_VPN_PROXY_URL`、`RK_VPN_TEST_URL`、`RK_VPN_NO_PROXY`。例如指定额外的内网绕过地址，先导出变量，再执行上面的安装代码块：

```bash
export RK_VPN_NO_PROXY=git.internal,redmine.internal
```

HTTPS 代理探测要求 CONNECT 成功、TLS 验证结果为 0，且目标返回 2xx 或 3xx。探测失败不会覆盖持久配置。环境文件为 `~/.config/rk-vpn-proxy/env.sh`（0600），配置及备份目录为 0700。生成的环境脚本仅在 Bash 中加载，避免影响使用 `.profile` 的 POSIX Shell。备份位于同目录的 `backups/`。安装器在 `.bashrc`、`.profile` 和已存在的优先登录入口中添加加载块，重复执行不会重复添加。

使用 `source` 可让当前终端生效。不希望影响当前终端时，也可以把下载好的临时文件交给子 Shell 执行（`bash "$tmp"`），只对安装子进程及后续新终端生效；不要使用 `curl ... | bash`，管道会掩盖下载失败的退出码。已有终端也可手动加载：

```bash
source ~/.config/rk-vpn-proxy/env.sh
curl -I https://www.google.com
```

默认 `no_proxy` 包含回环地址和 RFC1918 CIDR，保留用户原条目。配置绕过列表时注意：

- **绕过匹配针对 URL 中的主机名，不看解析出的 IP。** 内网服务若通过域名访问（例如 `codeindex.rock-chips.com` 解析到 10.10.11.5），`10.0.0.0/8` 之类的网段条目不会命中，必须把**域名本身**加入 `no_proxy`（配置文件或 `RK_VPN_NO_PROXY`），推荐带前导点的后缀写法 `.rock-chips.com`，curl、Chromium 和 Python 都按后缀匹配，且同时覆盖裸域名和所有子域名。
- **curl 7.86.0 之前的版本不支持 NO_PROXY 中的 CIDR 写法**（如 Ubuntu 22.04 自带的 7.81.0），这些网段条目在旧客户端上不生效，访问内网 Git/Gerrit/Redmine 等服务会意外经过代理，并被 Squid 的私网目标 ACL 拒绝（403 ERR_ACCESS_DENIED）。旧版 curl 客户端应把实际内网服务的主机名或 IP 通过 `RK_VPN_NO_PROXY` 或配置文件显式加入 `no_proxy`，并先在客户端验证：

```bash
curl --version | head -1
# 替换为真实内网地址；remote_ip 是代理地址说明仍会经过代理，是目标地址则已绕过
curl -sS -o /dev/null -w '%{http_code} %{remote_ip}\n' --max-time 10 -I https://codeindex.rock-chips.com/
```

`%{remote_ip}` 比观察 `curl -v` 的 `Trying` 行可靠：它直接给出本次请求实际连接（或经代理连接）的对端地址，脚本里也能直接断言。配置文件中的 `no_proxy` 会被校验，含 `*` 或 `<local>` 的 Windows 通配写法在 Linux 客户端上永远不命中，因此部署时直接拒绝，避免下发一条“看起来配了、实际不生效”的绕过规则。

Windows 系统代理的绕过列表不自动转换 CIDR，应添加具体内网域名/IP；安装器会把 `.example.com` 形式的条目同时写入 `*.example.com`（WinINet/浏览器）和 `.example.com`（curl.exe/WSL）。Git、Java、APT 等应用若另有显式代理配置，应按该应用的实际配置方式处理。

**WSL 注意**：Windows 11 的新版 WSL 默认开启 `autoProxy`，发行版启动时会把 Windows 系统代理及绕过列表原样导入为 WSL 内的 `http_proxy`/`no_proxy`，因此 `10.*`、`<local>` 这类 Windows 通配写法会出现在 `NO_PROXY` 里，而 curl 并不识别它们。在 Windows 绕过列表中加入内网域名（上一种方式，执行 `wsl --terminate <发行版名>` 重启后生效）即可；若希望 WSL 完全改用本项目的 `install.sh`，可在 `%USERPROFILE%\.wslconfig` 中设置 `[wsl2]` 下的 `autoProxy=false`。

推荐使用 SSH 获取同一个安装脚本。核对 SSH 主机密钥，按实际账户执行。下载失败时同样返回非零：

```bash
tmp=$(mktemp)
if ssh -o StrictHostKeyChecking=ask proxy_user@172.16.14.233 'cat /usr/local/lib/rk-vpn-proxy/build/client-install.sh' > "$tmp"; then
    source "$tmp"
    result=$?
else
    echo '下载安装脚本失败' >&2
    result=1
fi
rm -f -- "$tmp"
test "$result" -eq 0
```

### Windows / PowerShell

Windows 直接使用同一台 Ubuntu 主机的 HTTP 代理，无需在 Windows 安装 Squid 或公司 VPN 客户端。客户端需要能连接代理和下载端口，并在来源网段白名单内。

脚本使用 Windows PowerShell 5.1 语法，也可在 PowerShell 7 执行；需要系统提供 `curl.exe`。普通用户权限即可配置当前用户。

如果当前提示符是 `C:\Users\hcq>`，先执行 `powershell -NoProfile`，进入提示符以 `PS` 开头的 PowerShell。

有 `ssh.exe` 和代理主机登录权限时，推荐核对主机密钥后通过 SSH 获取安装器（替换实际账号）：

```powershell
$proxyScript = ssh.exe proxy_user@172.16.14.233 'cat /usr/local/lib/rk-vpn-proxy/build/client-install.ps1'
if ($LASTEXITCODE -ne 0) { throw "Installer download failed" }; & ([scriptblock]::Create(($proxyScript -join "`n"))) -SystemProxy
```

信任内网 HTTP 下载链路时，也可执行下面两行，包含终端环境及 Windows 用户代理（供遵循系统代理的浏览器/应用使用）：

```powershell
$proxyScript = curl.exe --noproxy "*" -fsSL http://172.16.14.233:8089/install.ps1
if ($LASTEXITCODE -ne 0) { throw "Installer download failed" }; & ([scriptblock]::Create(($proxyScript -join "`n"))) -SystemProxy
```

只需要 curl/Git 等终端工具时去掉 `-SystemProxy`。可以通过 `-ProxyUrl`、`-TestUrl`、`-NoProxy` 覆盖默认参数，也支持与 Bash 一致的 `RK_VPN_*` 环境变量。需要让 Windows 上的证书吊销检查也能出网时（见下文 `-WinHttpProxy`），在**管理员 PowerShell** 中追加该开关。

安装流程先通过显式代理验证 CONNECT、TLS 及目标的 2xx/3xx 响应。成功后将 `http_proxy`、`https_proxy`、`no_proxy` 写入当前进程及当前用户环境，清除当前用户的 `all_proxy`，最后自动执行 `curl.exe -I` 测试。

Windows 环境变量名不区分大小写。当前 PowerShell 会立即生效；持久配置供新启动的应用继承，已运行的终端、IDE 等可能需要完全退出后重开。Windows PowerShell 5.1 中的 `curl` 可能是命令别名，文档统一使用 `curl.exe`。

`-SystemProxy` 额外配置 HKCU 的 Windows 用户代理，保存并移除当前 PAC URL，通知 WinINet 刷新。它不转发全系统 TCP/UDP。Windows 绕过列表保留原条目并合并具体地址，`no_proxy` 中的 CIDR 不自动转换成 Windows 绕过规则。

`-WinHttpProxy` 额外配置**计算机级 WinHTTP 代理**（`netsh winhttp set proxy`），必须用管理员 PowerShell 执行。仅在主机只能经本代理访问外网时才需要：Windows 的证书吊销检查（cryptnet）走机器级 WinHTTP 而不是用户代理，未配置时 Schannel 类工具（`curl.exe`、部分 PowerShell 版本）会报 `CRYPT_E_REVOCATION_OFFLINE`，而浏览器、Git for Windows（OpenSSL）和 WSL 内的 curl 不受影响。WinHTTP 的绕过列表只接受主机名、通配符和 `<local>`，因此安装器只复制具体地址，跳过 CIDR 与 `.domain` 后缀；`-Uninstall` 会用 `netsh winhttp reset proxy` 还原为直连，并把修改前的原文打印出来供人工核对。

若 Clash Verge 等程序正在接管 Windows 系统代理，应先停止其接管，避免再次覆盖本项目设置。浏览器有独立代理配置或受到策略管理时，需按该应用实际设置处理。

首次修改前的环境变量及所需的 Windows 用户代理设置备份到 `%LOCALAPPDATA%\rk-vpn-proxy\backup.json`。重复安装保留原备份；恢复时执行：

```powershell
$proxyScript = curl.exe --noproxy "*" -fsSL http://172.16.14.233:8089/install.ps1
if ($LASTEXITCODE -ne 0) { throw "Installer download failed" }; & ([scriptblock]::Create(($proxyScript -join "`n"))) -Uninstall
```

恢复后备份归档到同目录的 `restored-*.json`。HTTP 获取代码的信任边界与 Linux 安装方式相同，也可通过 SSH 读取 `/usr/local/lib/rk-vpn-proxy/build/client-install.ps1` 后执行。

接口连通性可以先独立测试：

```powershell
Test-NetConnection 172.16.14.233 -Port 7897
curl.exe --proxy http://172.16.14.233:7897 -I https://www.google.com
```

Windows 注册表、环境变量持久化与备份恢复测试位于 `tests/test-windows.ps1`，CI 分别用 Windows PowerShell 5.1 和 PowerShell 7 执行。本地 Linux 上的 PowerShell 检查仅验证脚本语法，不能替代 Windows 实机验证。

参考：[Microsoft 环境变量说明](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables)、[Windows curl 说明](https://learn.microsoft.com/windows/curl/)、[WinINet Internet 选项](https://learn.microsoft.com/en-us/windows/win32/wininet/setting-and-retrieving-internet-options)。

## 运行维护

```bash
# 代理、防火墙和监控定时器
systemctl status rk-vpn-proxy.service rk-vpn-proxy-firewall.service rk-vpn-proxy-health.timer

# 健康检查结果和日志
systemctl status rk-vpn-proxy-health.service
systemctl show rk-vpn-proxy-health.service -p Result -p ExecMainStatus
journalctl -u rk-vpn-proxy-health.service -n 30 --no-pager

# 安装脚本下载服务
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

`install.sh` 会把固定动作的 `start`/`stop` 处理器安装为 `/usr/local/libexec/rk-vpn-proxy-control-handler`：`start` 先启防火墙再启代理，`stop` 只停代理、保留防火墙的断网保护。消费方（如 GMS Controller）只需用一个 socket 激活单元调用它，运行账号无需 sudo，也不必各自维护命令顺序：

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
或编辑 `/etc` 的权限。最小 sudoers 规则可分别限定 helper 的 `enable` / `disable` 动作，
输入通过 GMS API 和 helper 本身双重校验。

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

最小 sudoers 规则在既有两条之外新增：

```sudoers
GMS_SERVICE_USER ALL=(root) NOPASSWD: /usr/local/libexec/rk-vpn-proxy-client-control allow-add *, /usr/local/libexec/rk-vpn-proxy-client-control allow-remove *
```

helper 依赖安装时一并部署的 `/usr/local/lib/rk-vpn-proxy/build-installer.py` 与
`templates/`（渲染）及 `/usr/local/libexec/rk-vpn-proxy-deployment`（UFW 同步）；
缺失时动作直接失败并提示重新运行 `install.sh`，不会退化为自行拼装的配置。
