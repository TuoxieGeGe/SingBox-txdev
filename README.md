# SingBox-txdev

拖鞋专属 Sing-box 一键部署与多节点中转管理脚本。使用官方 sing-box 1.14.10 内核，适合个人或自有服务器管理。请遵守当地法规及服务商条款。

## 一键安装（SSH root）

```sh
curl -fsSL "https://raw.githubusercontent.com/TuoxieGeGe/SingBox-txdev/main/install.sh?t=$(date +%s)" -o /tmp/txdev-install.sh && sh /tmp/txdev-install.sh
```

新机器安装和已有机器升级统一使用上面的命令。时间参数避免旧 CDN 缓存；安装器校验并锁定对应版本的管理器文件。

后续进入中文管理菜单：`sbtx`（旧版 `txdev` 命令仍兼容）

```
1. 一键搭建本机 VLESS + HY2（IPv4/IPv6）
2. 新增 VLESS Reality 中转节点
3. 查看所有节点与链接
4. 删除指定节点
5. 查看服务状态
6. AI 域名库分流（指定 VLESS 落地）
0. 退出
```

- 节点名称回车可按协议自动命名；同类自动名称追加编号。
- **本机节点**：生成 VLESS Reality + Vision 和 Hysteria2，TCP/UDP 端口随机或输入指定端口。检测到可用 IPv4/IPv6 时可输出两种地址的链接；没有公网 IPv6 不会凭空生成 IPv6。输入 `-` 可跳过相应地址。
- **中转节点**：只需要粘贴已有落地机的完整 VLESS Reality TCP 链接（密码输入不回显）。每次追加独立入站、出站、路由、UUID、密钥及端口；不会覆盖旧中转。其他类型的落地链接暂不支持。
- **AI 分流**：选 6 启用、更换或关闭；将本机 VLESS/HY2 命中的 MetaCubeX 海外 AI 域名集 `category-ai-!cn`（含 Muse、ChatGPT 等，随规则库变化）路由至指定 VLESS Reality 出站。自动每 24 小时更新并缓存，非 AI 保持本机直出；全流量中转节点不受影响。不需要改变现有分享链接。
- **NAT**：自行在服务商控制台取得公网入口地址和映射端口，按提示填写内部监听端口与 IPv4 外部映射端口。自动识别的出口 IP 不一定就是 NAT 入口。IPv6 链接使用内部端口。
- **HY2**：UDP 必须可用，无域名时使用本机自签名证书，链接包含 `pinSHA256`。必须使用支持证书指纹的客户端；若客户端忽略 pin，请不要仅依赖跳过证书校验。
- 防火墙、安全组、NAT 规则不由脚本全局修改，请按提示只放行对应节点的 TCP/UDP 端口。
- 附加或删除节点前用官方 sing-box 校验配置；重启失败时恢复上一个配置。重启会短暂中断此脚本创建的连接。
- 所有 UUID、密码、Reality 私钥、证书和落地参数只在 VPS 的 `/etc/singbox-txdev/` 保存。不要上传该目录。公开仓库不包含实际节点凭证。
- 使用独立服务 `singbox-txdev`，不覆盖原有 sing-box 或 3x-ui。支持 Linux x86_64/aarch64，systemd/OpenRC（Debian、Ubuntu、Alpine 等）。无 init 的容器不支持。

## 维护

查看服务日志（systemd）：`journalctl -u singbox-txdev -n 30 --no-pager`。

在新机器先安装，选择 1 或 2；已安装的机器直接执行 `sbtx`。再次运行安装器会保留节点配置。
内核下载自 [SagerNet/sing-box v1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10)，按照上游资产 SHA-256 校验。

## 测试

`SINGBOX_TEST_BINARY=/path/to/sing-box python3 test_manager.py` 进行配置生成和解析测试。实际端到端网络连通性受服务器公网地址、端口映射、防火墙、落地节点和客户端影响。
