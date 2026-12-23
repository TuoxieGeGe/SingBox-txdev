#!/usr/bin/env python3
"""MiSub managed users: separate sing-box process, outbound HTTPS polling only."""
import copy
import fcntl
import getpass
import json
import os
import pathlib
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import unicodedata

import manager as m

ROOT = m.ROOT / "managed"
SETTINGS = ROOT / "agent.json"
CONFIG = ROOT / "config.json"
PROGRAM = "/usr/local/lib/singbox-txdev/managed_agent.py"
UNIT = "singbox-txdev-managed"
MARKER = "00000000-0000-4000-8000-000000000000"
POLL = 5
LEASE = 30

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class Denied(Exception):
    pass

def request(settings, endpoint, payload=None):
    """Never forward credentials on redirect; use TLS and a strict response size."""
    raw = None if payload is None else json.dumps(payload).encode()
    url = settings["url"] + "/api/managed/agent/" + endpoint
    req = urllib.request.Request(url, data=raw, headers={
        "Authorization": "Bearer " + settings["token"],
        "Content-Type": "application/json",
        "Cache-Control": "no-cache",
        "Accept": "application/json",
        "User-Agent": "SingBox-txdev-managed/1.0",
    })
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=4) as r:
            data = r.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as e:
        if e.code == 401: raise Denied("HTTP 401：代理令牌未通过认证，请在 MiSub 重新生成服务器代理令牌") from None
        if e.code == 403: raise Denied("HTTP 403：请求被网站拒绝，请检查 Cloudflare 安全事件（不是令牌已撤销的证明）") from None
        raise RuntimeError(f"MiSub 请求失败（HTTP {e.code}）") from None
    if len(data) > 1024 * 1024:
        raise ValueError("响应过大")
    return json.loads(data)

def read_settings():
    data = json.loads(SETTINGS.read_text())
    u = urllib.parse.urlsplit(data.get("url", ""))
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.path or u.query or u.fragment:
        raise ValueError("必须使用 HTTPS 网站根地址")
    if not re.fullmatch(r"[0-9a-f]{64}", data.get("token", "")):
        raise ValueError("无效代理令牌")
    return data

def list_sources(nodes):
    result = {}
    for group in nodes:
        if group.get("kind") == "AI":
            continue
        for i, meta in zip(group["inbounds"], group["share"]):
            if i["type"] in ("vless", "hysteria2"):
                result[i["tag"]] = (group, i, meta)
    return result

def clone_group(group, inbound, share, entry):
    cloned = copy.deepcopy(group)
    i, meta = copy.deepcopy(inbound), copy.deepcopy(share)
    i["listen_port"] = entry["port"]
    # Managed credentials are never accepted on the original sbtx listener.
    i["users"] = []
    meta["public_port"] = entry["public_port"]
    if i["type"] == "vless":
        meta["uuid"] = MARKER
    else:
        meta["password"] = MARKER
    cloned["inbounds"], cloned["share"] = [i], [meta]
    cloned["name"] = entry["name"]
    cloned.pop("auto_seq", None)
    return cloned

def catalog(settings, nodes):
    sources = list_sources(nodes)
    items, selected = [], {}
    for entry in settings["entries"]:
        tag = entry["tag"]
        if tag not in sources:
            raise ValueError("原节点不存在；请重新配置托管代理")
        group, inbound, share = sources[tag]
        cloned = clone_group(group, inbound, share, entry)
        selected[tag] = cloned
        items.append({"id": tag, "name": entry["name"], "links": m.links(cloned)})
    return items, selected

def build_config(selected, nodes, snapshot, agent_id=None):
    if not isinstance(snapshot, dict) or snapshot.get("leaseSeconds") != LEASE:
        raise ValueError("无效租约")
    if agent_id is not None and snapshot.get("agentId") != agent_id:
        raise ValueError("代理身份与清单不匹配")
    users = snapshot.get("users")
    if not isinstance(users, list) or len(users) > 10000:
        raise ValueError("用户列表不合法")
    groups = copy.deepcopy(selected)
    seen = set()
    for row in users:
        tag = row["node"]
        if tag not in groups:
            raise ValueError("收到不属于本机的节点")
        uid = str(uuid.UUID(row["id"]))
        cred = str(uuid.UUID(row["credential"]))
        if cred == MARKER or (tag,uid) in seen:
            raise ValueError("无效或重复认证凭据")
        seen.add((tag,uid))
        inbound = groups[tag]["inbounds"][0]
        if inbound["type"] == "vless":
            user = {"name": uid, "uuid": cred, "flow": m.FLOW}
        else:
            user = {"name": uid, "password": cred}
        inbound["users"].append(user)
    active = [g for g in groups.values() if g["inbounds"][0]["users"]]
    if not active:
        return None
    ai = next((n for n in nodes if n.get("kind") == "AI"),None)
    if ai:
        active.append(ai)
    config=m.config(active)
    if config.get("experimental"):
        config["experimental"]["cache_file"]["path"] = str(ROOT/"ai-cache.db")
    return config

def parse_indexes(value, limit):
    # Some SSH terminals using a legacy locale deliver UTF-8 as escaped bytes.
    repaired = value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    normalized = unicodedata.normalize("NFKC", repaired).strip()
    pieces = re.split(r"[,、;\s\ufffd]+", normalized)
    if not pieces or any(not re.fullmatch(r"[0-9]+", p) for p in pieces):
        raise ValueError("节点选择无效")
    indexes = [int(p) for p in pieces]
    if len(set(indexes)) != len(indexes) or any(i < 1 or i > limit for i in indexes):
        raise ValueError("节点选择无效")
    return indexes

def configure():
    sources=list_sources(m.load())
    if not sources: raise SystemExit("先通过 sbtx 创建本机或中转节点")
    if SETTINGS.exists() and input("已有托管配置，重新配置需停止独立托管入口。继续？[y/N] ").strip().lower()!="y": return
    url=input("MiSub 网站根地址（https://...）：").strip().rstrip("/")
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise SystemExit("网站地址格式错误，填写 HTTPS 根地址")
    token=getpass.getpass("粘贴 MiSub 代理令牌（不回显）：").strip()
    if not re.fullmatch(r"[0-9a-f]{64}",token):
        raise SystemExit("代理令牌格式错误，必须粘贴服务器生成的 64 位十六进制令牌")
    try:
        snapshot=request({"url":url,"token":token},"snapshot")
        if not isinstance(snapshot,dict) or snapshot.get("leaseSeconds")!=LEASE or not snapshot.get("agentId"):
            raise ValueError("MiSub 返回的代理身份不合法")
    except (Denied,RuntimeError,ValueError,OSError) as err:
        raise SystemExit(f"代理认证预检失败：{err}") from None
    print("代理认证通过。")
    print("选择要托管的现有入站；旧节点和共享凭据保留，不会被覆盖。")
    keys=list(sources)
    for idx,k in enumerate(keys,1):
        g,i,_=sources[k]; print(idx,g["name"],i["type"],"原端口",i["listen_port"])
    while True:
        try:
            indexes=parse_indexes(input("输入序号（例如 1,3,4，支持中英文逗号）："),len(keys))
            break
        except ValueError:
            print("节点选择无效，请重新输入（例如 1,3,4）。")
    entries=[]; used=set()
    for idx in indexes:
        tag=keys[idx-1]; g,i,_=sources[tag]
        kind="TCP" if i["type"]=="vless" else "UDP"
        name=input(f"{g['name']} {kind} 托管节点名称（回车用原名）：").strip() or g["name"]
        while True:
            try:
                raw_port=input(f"{name} 独立监听端口（{kind}，回车随机）：").strip()
                port=int(raw_port) if raw_port else m.available(0,kind,i["listen"])
                if 1024<=port<=65535 and (kind,port) not in used and m.available(port,kind,i["listen"]):
                    print(f"使用监听端口：{port}")
                    break
            except (ValueError,OSError):
                pass
            print("端口无效或占用")
        used.add((kind,port))
        public=input("公网 IPv4 映射端口（回车=监听端口；NAT 机请填已分配端口）：").strip()
        public_port=int(public or port)
        if not 1<=public_port<=65535:raise ValueError("公网端口无效")
        entries.append({"tag":tag,"name":name,"port":port,"public_port":public_port})
    data={"url":url,"token":token,"entries":entries}
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not re.fullmatch(r"[0-9a-f]{64}",token): raise ValueError("网站或令牌格式无效")
    items,_=catalog(data,m.load())
    try:
        response=request(data,"inventory",{"nodes":items})
        if response.get("ok") is not True: raise ValueError("注册节点失败")
    except (Denied,RuntimeError,ValueError,OSError) as err:
        raise SystemExit(f"代理清单上传失败：{err}") from None
    m.atomic(SETTINGS,data)
    print("托管节点清单已注册。请确认防火墙/NAT 允许新监听端口，再启动托管服务。")
    for entry in entries:print(entry["name"],entry["port"],"公网端口",entry["public_port"])

def install_service():
    read_settings()
    if pathlib.Path("/run/systemd/system").is_dir():
        p=pathlib.Path("/etc/systemd/system")/(UNIT+".service")
        p.write_text(f"""[Unit]
Description=SingBox-txdev MiSub managed agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 {PROGRAM} run
Restart=on-failure
RestartSec=3
KillMode=control-group
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
""")
        p.chmod(0o644)
        m.run("systemctl","daemon-reload");m.run("systemctl","enable",UNIT);m.run("systemctl","restart",UNIT)
    elif pathlib.Path("/sbin/rc-service").exists():
        p=pathlib.Path("/etc/init.d")/UNIT
        p.write_text(f'''#!/sbin/openrc-run
description="SingBox-txdev MiSub managed agent"
supervisor=supervise-daemon
command=/usr/bin/python3
command_args="{PROGRAM} run"
respawn_delay=3
depend() {{ need net; }}
''')
        p.chmod(0o755);m.run("rc-update","add",UNIT,"default")
        m.run("rc-service",UNIT,"restart")
    else: raise RuntimeError("需要 systemd 或 OpenRC")
    print("托管服务已启动（与旧 sbtx 服务独立）")

def stop_child(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=1)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

def run_agent():
    settings=read_settings()
    work=queue.Queue(maxsize=1); results=queue.Queue(maxsize=1)
    def network():
        last_inventory=None; last_sent=0
        while True:
            job=work.get()
            started,items=job
            try:
                fingerprint=json.dumps(items,sort_keys=True,ensure_ascii=False)
                if last_inventory!=fingerprint or time.monotonic()-last_sent>=60:
                    r=request(settings,"inventory",{"nodes":items})
                    if r.get("ok") is not True: raise ValueError("清单同步失败")
                    last_inventory=fingerprint;last_sent=time.monotonic()
                result=request(settings,"snapshot")
                results.put((started,result,None))
            except Exception as err:
                results.put((started,None,err))
    threading.Thread(target=network,daemon=True).start()
    stopping=False
    def on_signal(*_):
        nonlocal stopping
        stopping=True
    signal.signal(signal.SIGTERM,on_signal); signal.signal(signal.SIGINT,on_signal)
    proc=None; applied=None; deadline=0; pending=False; next_poll=0; selected={}; nodes=[]; agent_id=None
    try:
        while not stopping:
            current=time.monotonic()
            if deadline and current>=deadline:
                stop_child(proc);proc=None;applied=None;deadline=0
                print("托管租约超时，已关闭托管入口",flush=True)
            if proc is not None and proc.poll() is not None:
                proc=None;applied=None
            try:
                started,snapshot,err=results.get_nowait();pending=False
                if isinstance(err,Denied):
                    stop_child(proc);proc=None;applied=None;deadline=0
                    print("代理授权失效，托管入口已关闭",flush=True)
                elif err:
                    print("托管同步未成功，保留旧入口至租约到期",flush=True)
                elif time.monotonic() < started+LEASE:
                    if agent_id is None:
                        agent_id=snapshot.get("agentId")
                    cfg=build_config(selected,nodes,snapshot,agent_id)
                    if cfg != applied or (cfg and proc is None):
                        # Close old authenticated sessions before changing users.
                        stop_child(proc);proc=None;applied=None;deadline=0
                        if cfg:
                            m.atomic(CONFIG,cfg)
                            m.run(m.CORE,"check","-c",str(CONFIG),timeout=8)
                            if time.monotonic()>=started+LEASE:raise ValueError("租约已过期")
                            proc=subprocess.Popen([m.CORE,"run","-c",str(CONFIG)])
                        applied=cfg
                        print(f"托管配置已更新：{len(snapshot['users'])} 组用户授权",flush=True)
                    deadline=started+LEASE
            except queue.Empty:
                pass
            except Exception:
                stop_child(proc);proc=None;applied=None;deadline=0
                print("托管配置异常，已关闭托管入口以防旧凭据继续生效",flush=True)
            if not pending and current>=next_poll:
                try:
                    nodes=m.load();items,selected=catalog(settings,nodes)
                    work.put_nowait((time.monotonic(),items));pending=True
                except Exception:
                    stop_child(proc);proc=None;applied=None;deadline=0
                    print("本机节点配置异常，托管入口已关闭",flush=True)
                next_poll=current+POLL
            time.sleep(0.25)
    finally:
        stop_child(proc)

if __name__=="__main__":
    if os.geteuid()!=0: raise SystemExit("请使用 root")
    os.umask(0o077);ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    mode=sys.argv[1] if len(sys.argv)==2 else "configure"
    if mode=="configure": configure()
    elif mode=="install-service": install_service()
    elif mode=="run":
        with open(ROOT/"agent.lock","w") as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise SystemExit("另一个托管代理正在运行")
            run_agent()
    else:raise SystemExit("用法：managed_agent.py configure | install-service | run")
