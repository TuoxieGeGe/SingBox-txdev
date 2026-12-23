#!/bin/sh
# SingBox-txdev — only manages its own service and files.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" = 0 ] || { echo "请用 root 运行（sudo -i）"; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "仅支持 Linux VPS"; exit 1; }
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
    init=systemd
elif command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
    init=openrc
else
    echo "需要 systemd 或 OpenRC（不支持无 init 的容器）"; exit 1
fi
version=1.14.10
case "$(uname -m)" in
    x86_64|amd64) arch=amd64; sha=735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef ;;
    aarch64|arm64) arch=arm64; sha=93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578 ;;
    *) echo "不支持的 CPU 架构"; exit 1 ;;
esac
suffix=
if command -v apk >/dev/null; then
    suffix=-musl
    case "$arch" in
        amd64) sha=24a403542634e41096e485a3ecf771a536a809450d31fe1794d41eba38ea4182 ;;
        arm64) sha=a7d6e6d3a77e572735994a3dda96a48f60b454463d2b03a6fa65bf783e3726a1 ;;
    esac
fi
if ! command -v curl >/dev/null || ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v sha256sum >/dev/null; then
    if command -v apk >/dev/null; then
        apk add --no-cache ca-certificates curl python3 openssl
    elif command -v apt-get >/dev/null; then
        apt-get update
        apt-get install -y ca-certificates curl python3 openssl coreutils
    elif command -v dnf >/dev/null; then
        dnf install -y ca-certificates curl python3 openssl coreutils
    else
        echo "请先安装 curl、python3、openssl、sha256sum"; exit 1
    fi
fi

umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
lib=/usr/local/lib/singbox-txdev
etc=/etc/singbox-txdev
install -d -m 755 "$lib"
install -d -m 700 "$etc"
if [ ! -x "$lib/sing-box" ] || ! "$lib/sing-box" version | grep -q "^sing-box version $version$"; then
    asset="sing-box-$version-linux-$arch$suffix"
    echo "下载并校验官方 sing-box $version..."
    curl -fLSs --connect-timeout 15 --max-time 180 "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset.tar.gz" -o "$tmp/core.tgz"
    printf '%s  %s\n' "$sha" "$tmp/core.tgz" | sha256sum -c -
    tar -xzf "$tmp/core.tgz" -C "$tmp"
    binary="$tmp/$asset/sing-box"
    [ -x "$binary" ] || { echo "压缩包缺少内核"; exit 1; }
    "$binary" version
    install -m 755 "$binary" "$lib/sing-box.new"
    mv -f "$lib/sing-box.new" "$lib/sing-box"
fi
echo "下载并校验 txdev 管理器..."
curl -fLSs --connect-timeout 15 --max-time 60 "https://raw.githubusercontent.com/TuoxieGeGe/SingBox-txdev/dc4930e1253865bd5926fa12e1eee185362acd83/manager.py" -o "$tmp/manager.py"
printf '%s  %s\n' 532200a924b791867dc10721609a0ce2b85a61e2c50a72a5264ab562452ca9b1 "$tmp/manager.py" | sha256sum -c -
python3 -m py_compile "$tmp/manager.py"
install -m 755 "$tmp/manager.py" "$lib/manager.py.new"
mv -f "$lib/manager.py.new" "$lib/manager.py"
if [ ! -f "$etc/config.json" ] && [ ! -f "$etc/nodes.json" ]; then
    python3 -c 'import sys; sys.path.insert(0,"/usr/local/lib/singbox-txdev"); import manager as m; m.atomic(m.CONFIG,m.config([])); m.atomic(m.STATE,[])'
elif [ ! -f "$etc/config.json" ] || [ ! -f "$etc/nodes.json" ]; then
    echo "本机 txdev 配置不完整，停止安装以保护数据"; exit 1
fi
"$lib/sing-box" check -c "$etc/config.json"
if [ "$init" = systemd ]; then
    cat > /etc/systemd/system/singbox-txdev.service <<'UNIT'
[Unit]
Description=SingBox-txdev
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/singbox-txdev/sing-box run -c /etc/singbox-txdev/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 /etc/systemd/system/singbox-txdev.service
    systemctl daemon-reload
    systemctl enable --now singbox-txdev
else
    cat > /etc/init.d/singbox-txdev <<'OPENRC'
#!/sbin/openrc-run
description="SingBox-txdev"
supervisor=supervise-daemon
command=/usr/local/lib/singbox-txdev/sing-box
command_args="run -c /etc/singbox-txdev/config.json"
respawn_delay=3
respawn_max=5
depend() { need net; }
OPENRC
    chmod 755 /etc/init.d/singbox-txdev
    rc-update add singbox-txdev default
    rc-service singbox-txdev status >/dev/null 2>&1 || rc-service singbox-txdev start
fi
cat > "$tmp/txdev" <<'WRAP'
#!/bin/sh
exec python3 /usr/local/lib/singbox-txdev/manager.py "$@"
WRAP
install -m 755 "$tmp/txdev" /usr/local/bin/sbtx
install -m 755 "$tmp/txdev" /usr/local/bin/txdev
echo "安装完成，以后执行 sbtx 即可进入管理菜单。"
rm -rf "$tmp"
trap - EXIT HUP INT TERM
exec /usr/local/bin/sbtx
