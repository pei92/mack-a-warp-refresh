# mack-a WARP IPv6 一键刷新

为 [mack-a/v2ray-agent](https://github.com/mack-a/v2ray-agent) 的 WARP IPv6 分流编写。支持 Xray 和 sing-box，复用已安装的 [warp-reg](https://github.com/badafans/warp-reg)。脚本保留原有域名、入站、用户和路由优先级，无需重填 Google 域名或开启全局代理。

## 快速使用

以 **root** 登录 VPS，在 Bash 中执行。命令会下载并运行 main 分支的[脚本](./warp-refresh.sh)，建议先审阅源码。首次使用建议先检测。

### 只检测当前 WARP IPv6

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/pei92/mack-a-warp-refresh/main/warp-refresh.sh) --check
```

不会注册设备、改动 mack-a 配置或重启服务。会在本机启动短时测试核心，创建私有工作目录和互斥锁。

### 一键检测并按需刷新

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/pei92/mack-a-warp-refresh/main/warp-refresh.sh)
```

Google 搜索页显示 IP 地区为中国大陆或香港，或检测到对应地区跳转时，脚本会尝试新注册。默认最多 3 次。通过后会自动写入配置并重启相关核心，**现有节点连接可能短暂中断**。不需要卸载原分流。

指定最多 5 次（允许 1 至 10 次）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/pei92/mack-a-warp-refresh/main/warp-refresh.sh) 5
```

### 主动更换出口

当前出口地区检测通过，或 Google 要求人机验证、返回限流时，可以指定 `--force` 尝试更换出口。当前 WARP 连接失败或搜索页缺少可识别的 IP 地区且未命中已知风控特征时，仍会停止。所有候选出口都必须通过 Google 地区检测且 Trace IPv6 与原地址不同。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/pei92/mack-a-warp-refresh/main/warp-refresh.sh) --force 3
```

### 回滚

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/pei92/mack-a-warp-refresh/main/warp-refresh.sh) --rollback
```

优先恢复未完成的写入，否则恢复最近一次成功刷新的本地备份并重启相关服务。脚本会核对文件摘要。若刷新后又用 vasma 修改了相关配置，脚本可能拒绝覆盖，请手动比对备份。回滚不撤销远端注册，也不保证恢复原公网 IP。

## 运行要求

- Linux、systemd、Bash、curl、Python 3.8+（仅标准库）和可用的 CA 证书。Debian / Ubuntu 可运行 `apt-get update && apt-get install -y python3 curl ca-certificates`。
- 已通过 `vasma → 分流工具 → WARP 分流【第三方 IPv6】→ 添加域名` 配置 Google。脚本不会创建新分流规则。请在运行期间暂停其他配置变更。
- 使用 mack-a 标准路径、普通 JSON 文件、单对端用户态 WireGuard、已运行的 `xray.service` 或 `sing-box.service`。不支持 OpenRC、容器内自定义路径或旧式 sing-box WireGuard outbound。
- VPS DNS 能解析 AAAA，网络允许访问 WARP 对端、Google 和 Cloudflare Trace。临时 SOCKS5 只监听随机的本机回环端口，无需开放防火墙端口。
- 如果两个核心都配置了 WARP IPv6，脚本要求两者都通过。检测到标准 WARP IPv4 出站时拒绝刷新，以免破坏共享注册。不要用于付费、组织或自定义共享注册。

## 检测原理与结果

1. 读取现有 WireGuard 出站，独立启动相同的代理核心。临时配置只保留被测出口。通过 SOCKS5 发送 IPv6 目标地址，保留域名用于 TLS 证书校验。
2. 请求 [Cloudflare Trace](https://www.cloudflare.com/cdn-cgi/trace)，要求 `warp=on` 或 `warp=plus`，并且 `ip` 为 IPv6。随后通过同一临时代理直接在 Google 搜索 `weather`（`hl=zh-CN&pws=0`）。遇到重定向时显示目标主机和路径，省略查询参数和片段，不跟随跳转。只读取静态 HTML 页脚，要求有 IP 定位说明和唯一可识别的地区。脚本不运行 JavaScript，不读取浏览器登录信息。
3. 需要刷新时，运行 mack-a 已安装的 `warp-reg`。新注册先在临时核心上验证。地址未变、地区不符合要求、限流、地区不明或隧道探测失败的候选都会被跳过，直到成功或用完尝试次数。所有候选都未通过则不修改线上配置。每次尝试可能产生新的远端设备注册，请避免高频执行。
4. 写入前备份，逐个文件原子替换，校验核心配置并重启服务。再次读取配置并用临时代理复测。写入、重启或复测失败时尝试自动回滚。异常断电等情况请使用 `--rollback`。

| 当前出口检测结果 | 含义与动作 |
| --- | --- |
| 搜索页 IP 地区为中国大陆或香港 | 可尝试换出口 |
| 搜索页 IP 地区明确为其他已识别地区 | 地区检测通过 |
| HTTP 200 但缺少 IP 地区、地区冲突或需要 JavaScript | 无法确认，停止操作 |
| 3xx 且包含 hkredirect，或跳至 google.com.hk / google.cn | 检测到地区跳转，可尝试换出口 |
| HTTP 429、/sorry/ 或已知验证页面 | 默认停止，仅 `--force` 可尝试更换出口 |
| 其他重定向、DNS、TLS、隧道或 Trace 异常 | 无法确认，停止操作 |

退出码：`0` 表示完成或无需刷新，`2` 表示仅检测时发现中国大陆、香港或对应地区跳转，`1` 表示运行失败或未找到符合条件的出口。命令行参数错误也可能由 argparse 返回 2。

**检测边界**：Trace 显示的是 Cloudflare 看到的地址。Google 看到的地址可能不同。HTTP 200 无法保证搜索地区、Gemini 可用性或账号归属。临时代理直接使用指定出口，不能证明真实客户端流量命中了分流规则。刷新后请连接节点，在无痕窗口访问 Google，并在 mack-a 日志中确认命中 `wireguard_out_IPv6` 或 `wireguard_endpoints_IPv6`。

## 文件和隐私

仅按需更新以下文件。sing-box 的合并配置会重新格式化，脚本只调整相应 WireGuard endpoint 的地址和密钥等注册字段。

| 用途 | 路径 |
| --- | --- |
| 注册缓存 | `/etc/v2ray-agent/warp/config` |
| Xray 出站 | `/etc/v2ray-agent/xray/conf/wireguard_out_IPv6.json` |
| sing-box 片段 | `/etc/v2ray-agent/sing-box/conf/config/wireguard_endpoints_IPv6.json` |
| sing-box 运行配置 | `/etc/v2ray-agent/sing-box/conf/config.json` |
| 本地备份 | `/var/lib/mack-a-warp-refresh/backup-*` |

备份目录仅 root 可访问。历史备份不会自动清理，可能包含设备私钥、令牌及节点用户资料，请勿公开或上传。若回滚失败，保留现场，查看 `systemctl status xray sing-box` 和对应服务日志，按备份中的目录结构恢复。不要把注册配置粘贴到公开 Issue。

## 开发验证

```bash
bash -n warp-refresh.sh
python3 test_refresh.py
```

离线测试使用模拟注册、响应及服务管理，覆盖规则保留、异常跳转、无变化、IPv4 保护和回滚。另用 Xray 26.11.9 和 sing-box 1.14.9 的 Windows 发行包验证了临时配置解析、启动及本机 SOCKS5 握手。尚未在真实 Linux VPS 上进行 WARP 注册和端到端联网验证。
