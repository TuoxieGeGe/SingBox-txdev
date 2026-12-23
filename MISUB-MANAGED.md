# MiSub 托管用户代理（预览版）

用于自有 VPS 的 SingBox-txdev 1.1.0 本机 / 中转 VLESS Reality 和 Hysteria2 节点。
旧节点、旧凭据、原 sbtx 服务不变；托管入口使用独立端口和独立 sing-box 进程。
服务器经 HTTPS 主动连接 MiSub，不另开管理 API。每个用户随机凭据，用户删除后同步撤销。
正常约 5 秒轮询；网络失联约 30 秒租约过期关闭托管入口。撤销时重启独立进程，
其余托管用户现有连接也会短暂中断、自动重连；旧 sbtx 服务无影响。

## 接入
先安装原 sbtx 并创建节点。MiSub 托管用户页生成服务器代理令牌。
以 root 在 VPS 执行：
```bash
curl -fsSL https://raw.githubusercontent.com/TuoxieGeGe/SingBox-txdev/managed-agent-txdev/managed_agent.py -o /tmp/managed_agent.py && install -m 755 /tmp/managed_agent.py /usr/local/lib/singbox-txdev/managed_agent.py && python3 /usr/local/lib/singbox-txdev/managed_agent.py configure && python3 /usr/local/lib/singbox-txdev/managed_agent.py install-service
```
输入 HTTPS 根地址（不要带 /api 或订阅路由）、代理令牌、选择已有入口、未占用端口。
防火墙开放新的 TCP(VLESS) / UDP(HY2) 端口，NAT 机配置转发后填实际公网端口。
IPv6 使用监听端口。TLS 私钥保留在 VPS。
回到 MiSub 刷新托管节点、创建用户、复制相应订阅。
原始分享链接不受这里控制；已分发的共享凭据须单独更换，不能靠删订阅撤销。
请先使用测试账户和测试 VPS 实际验证订阅、旧凭据、新凭据及删除后的连通性，再分享。
 
systemd 状态：`systemctl status singbox-txdev-managed --no-pager`；
OpenRC 状态：`rc-service singbox-txdev-managed status`。
停止托管服务不会停止原本 sbtx。
