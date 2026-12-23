#!/usr/bin/env python3
"""SingBox-txdev: local-only management of authenticated sing-box endpoints."""
import base64, copy, fcntl, getpass, hashlib, ipaddress, json, os, pathlib
import re, secrets, socket, ssl, subprocess, sys, tempfile, time, uuid
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

ROOT = pathlib.Path("/etc/singbox-txdev")
STATE = ROOT / "nodes.json"
CONFIG = ROOT / "config.json"
CORE = "/usr/local/lib/singbox-txdev/sing-box"
SERVICE = "singbox-txdev"
VERSION = "1.1.0"
AI_TAG = "tx-ai-out"
AI_RULE_TAG = "tx-ai-domains"
AI_RULE_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ai-!cn.srs"
SNI = "www.npmjs.com"
HY_SNI = "singbox-txdev.local"
FLOW = "xtls-rprx-vision"

def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)

def output(*args, timeout=15):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=timeout).strip()

def atomic(path, value):
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def service(action):
    if pathlib.Path("/run/systemd/system").is_dir():
        args = (["systemctl","is-active","--quiet",SERVICE] if action=="check" else ["systemctl","--no-pager",action,SERVICE])
    elif pathlib.Path("/sbin/rc-service").exists():
        args = ["rc-service", SERVICE, "status" if action=="check" else action]
    else:
        raise RuntimeError("需要 systemd 或 OpenRC")
    return run(*args)

def config(nodes):
    c = {"log":{"level":"warn","timestamp":True},
         "dns":{"servers":[{"type":"local","tag":"local"}],"final":"local"},
         "inbounds":[], "outbounds":[{"type":"direct","tag":"direct"}],
         "route":{"rules":[],"final":"direct","default_domain_resolver":"local"}}
    direct_tags=[]
    ai = next((n for n in nodes if n.get("kind")=="AI"),None)
    for n in nodes:
        if n.get("kind")=="AI":
            continue
        c["inbounds"].extend(n["inbounds"])
        if n.get("outbound"):
            c["outbounds"].append(n["outbound"])
            c["route"]["rules"].append({"inbound":n["inbounds"][0]["tag"],
                                       "action":"route","outbound":n["outbound"]["tag"]})
        else:
            direct_tags.extend(i["tag"] for i in n["inbounds"])
    if ai and direct_tags:
        c["outbounds"].append(ai["outbound"])
        c["route"]["rule_set"]=[{"type":"remote","tag":AI_RULE_TAG,
            "format":"binary","url":AI_RULE_URL,"update_interval":"24h"}]
        c["route"]["rules"].extend([
            {"inbound":direct_tags,"action":"sniff"},
            {"inbound":direct_tags,"rule_set":[AI_RULE_TAG],"action":"route","outbound":AI_TAG}
        ])
        c["experimental"]={"cache_file":{"enabled":True,"path":str(ROOT/"ai-cache.db")}}
    return c

def load():
    if not STATE.exists():
        return []
    return json.loads(STATE.read_text())

def apply(old, new):
    if load() != old:
        raise RuntimeError("配置已被其他进程修改，请重试")
    candidate = ROOT / ".candidate.json"
    atomic(candidate, config(new))
    try:
        run(CORE, "check", "-c", str(candidate))
        # A transaction journal permits recovery even if an SSH session is interrupted.
        journal = ROOT / "pending.json"
        atomic(journal, old)
        try:
            atomic(CONFIG, config(new))
            atomic(STATE, new)
            service("restart")
            time.sleep(3 if any(n.get("kind")=="AI" for n in new) else 1)
            service("check")
        except BaseException:
            atomic(CONFIG, config(old))
            atomic(STATE, old)
            try:
                service("restart")
            except Exception:
                print("旧配置已恢复，但服务启动失败，请检查系统日志。")
                raise
            journal.unlink(missing_ok=True)
            raise
        atomic(ROOT/"nodes.backup.json", old)
        journal.unlink(missing_ok=True)
    finally:
        candidate.unlink(missing_ok=True)

def recover():
    journal = ROOT/"pending.json"
    if journal.exists():
        old = json.loads(journal.read_text())
        atomic(CONFIG, config(old))
        atomic(STATE, old)
        service("restart")
        journal.unlink()
        print("检测到上次中断，已恢复旧配置。")

def listen_host():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::", 0))
        return "::"
    except OSError:
        return "0.0.0.0"

def available(port, kind, host):
    af = socket.AF_INET6 if host == "::" else socket.AF_INET
    sock = socket.SOCK_DGRAM if kind == "UDP" else socket.SOCK_STREAM
    with socket.socket(af, sock) as s:
        if af == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind((host,port))
        return s.getsockname()[1]

def port_prompt(nodes, kind, host):
    used = {i["listen_port"] for n in nodes for i in n["inbounds"] if (i["type"]=="vless") == (kind=="TCP")}
    while True:
        try:
            x = input(f"{kind} 端口（回车随机）：").strip()
            p = int(x) if x else 0
            if x and not 1 <= p <= 65535: raise ValueError
            p = available(p,kind,host)
            if p not in used: return p
        except (ValueError,OSError): pass
        print("端口无效或被占用，请换一个。")

def mapped_port(port, addresses):
    if "4" not in addresses: return port
    raw=input(f"IPv4 外部映射端口（NAT 专用，回车={port}）：").strip()
    p=int(raw) if raw else port
    if not 1<=p<=65535: raise ValueError("外部端口无效")
    return p

def detect_ip(version):
    try:
        result = output("curl",f"-{version}","-fsS","--connect-timeout","3","--max-time","5","https://api64.ipify.org",timeout=6)
        ip = ipaddress.ip_address(result)
        if ip.version == version and ip.is_global: return str(ip)
    except Exception: pass
    return ""

def address_prompt(host):
    addresses = {}
    for ver in (4,6):
        if ver == 6 and host != "::": continue
        default = detect_ip(ver)
        raw = input(f"IPv{ver} 公网连接地址 [{default or '无'}]（回车默认，-跳过）：").strip()
        value = (raw or default).strip("[]")
        if value == "-" or not value: continue
        try:
            ip = ipaddress.ip_address(value)
            if ip.version != ver: raise ValueError("IP 版本不匹配")
        except ValueError:
            # domains may be used as a public address, but not an invalid IP literal
            if ":" in value or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*",value) or re.fullmatch(r"[0-9.]+",value):
                raise ValueError("连接地址无效")
        addresses[str(ver)] = value
    if not addresses: raise ValueError("至少需要一个入口地址")
    return addresses

def name_prompt(nodes, relay=False):
    name = input("节点名称（回车按协议自动命名）：").strip()
    used = {n["name"].casefold() for n in nodes}
    if name:
        if name.casefold() in used:
            raise ValueError("名称不能重复")
        return name, 0
    base = "VLESS" if relay else "VLESS + HY2"
    seq = max([n.get("auto_seq",0) for n in nodes] or [0])+1
    while True:
        name = base if seq==1 else f"{base} {seq:02d}"
        if name.casefold() not in used:
            return name, seq
        seq += 1

def keypair():
    result = output(CORE,"generate","reality-keypair")
    keys = dict(re.findall(r"(PrivateKey|PublicKey):\s*(\S+)", result))
    if set(keys) != {"PrivateKey","PublicKey"}:
        raise RuntimeError("Reality 密钥生成失败")
    return keys

def reality_entry(tag, port, host, sni=SNI):
    keys = keypair()
    unique = str(uuid.uuid4())
    sid = secrets.token_hex(4)
    inbound = {"type":"vless","tag":tag,"listen":host,"listen_port":port,
        "users":[{"uuid":unique,"flow":FLOW}],
        "tls":{"enabled":True,"server_name":sni,
            "reality":{"enabled":True,"handshake":{"server":sni,"server_port":443},
                       "private_key":keys["PrivateKey"],"short_id":[sid]}}}
    share = {"uuid":unique,"pbk":keys["PublicKey"],"sid":sid,"sni":sni}
    return inbound, share

def certificate():
    cert = ROOT/"hy2.crt"
    key = ROOT/"hy2.key"
    if cert.exists() != key.exists():
        raise RuntimeError("HY2 证书和私钥不完整，请检查本机证书文件")
    if not cert.exists():
        run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-nodes","-sha256","-days","3650","-subj","/CN="+HY_SNI,
            "-addext","subjectAltName=DNS:"+HY_SNI,
            "-keyout",str(key),"-out",str(cert),
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        os.chmod(key,0o600)
        os.chmod(cert,0o600)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    return str(cert),str(key),hashlib.sha256(der).hexdigest()

def hy_entry(tag,port,host):
    cert,key,pin = certificate()
    password = secrets.token_urlsafe(24)
    return ({"type":"hysteria2","tag":tag,"listen":host,"listen_port":port,
             "users":[{"password":password}],
             "tls":{"enabled":True,"server_name":HY_SNI,"alpn":["h3"],
                    "certificate_path":cert,"key_path":key}},
            {"password":password,"sni":HY_SNI,"pin":pin})

def parse_vless(link,tag):
    u = urlsplit(link.strip())
    q = {k:v[0] for k,v in parse_qs(u.query,keep_blank_values=True).items()}
    if u.scheme != "vless" or q.get("security")!="reality" or q.get("type","tcp") not in ("tcp","raw"):
        raise ValueError("仅支持 VLESS + Reality + TCP 的落地链接")
    if q.get("encryption","none") != "none" or q.get("flow","") not in ("",FLOW):
        raise ValueError("暂不支持其他加密或 flow")
    if not u.hostname or not u.port or not u.username or not q.get("pbk") or not q.get("sni"):
        raise ValueError("落地链接缺少必需参数")
    sid=q.get("sid","")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}",sid):
        raise ValueError("落地 short ID 格式错误")
    pbk=q["pbk"]
    try:
        if len(base64.urlsafe_b64decode(pbk+"="*((-len(pbk))%4))) != 32: raise ValueError
    except Exception: raise ValueError("落地 public key 格式错误") from None
    o={"type":"vless","tag":tag,"server":u.hostname,"server_port":u.port,
       "uuid":str(uuid.UUID(unquote(u.username))),
       "tls":{"enabled":True,"server_name":q["sni"],
              "utls":{"enabled":True,"fingerprint":q.get("fp") or "chrome"},
              "reality":{"enabled":True,"public_key":pbk,"short_id":sid}}}
    if q.get("flow"): o["flow"]=q["flow"]
    return o

def authority(host,port):
    return ("["+host+"]" if ":" in host else host)+":"+str(port)

def links(n):
    result=[]
    for ver, host in n["addresses"].items():
        for i, meta in zip(n["inbounds"],n["share"]):
            port=meta.get("public_port",i["listen_port"]) if ver=="4" else i["listen_port"]
            protocol="VLESS" if i["type"]=="vless" else "HY2"
            seq=n.get("auto_seq",0)
            if seq:
                label=quote(protocol+(f" {seq:02d}" if seq>1 else "")+" | IPv"+ver,safe="")
            else:
                label=quote(n["name"]+" | IPv"+ver+" | "+protocol,safe="")
            if i["type"]=="vless":
                params={"encryption":"none","flow":FLOW,"security":"reality","type":"tcp","fp":"chrome",
                        "sni":meta["sni"],"pbk":meta["pbk"],"sid":meta["sid"]}
                result.append("vless://"+meta["uuid"]+"@"+authority(host,port)+"?"+urlencode(params)+"#"+label)
            else:
                params={"sni":meta["sni"],"insecure":"1","pinSHA256":meta["pin"]}
                result.append("hysteria2://"+quote(meta["password"],safe="")+"@"+authority(host,port)+"?"+urlencode(params)+"#"+label)
    return result

def new_node(nodes, relay=False):
    name, auto_seq = name_prompt(nodes,relay)
    tag = "tx-"+uuid.uuid4().hex[:12]
    host = listen_host()
    addresses = address_prompt(host)
    if relay:
        o=parse_vless(getpass.getpass("粘贴完整落地 VLESS 链接（隐藏输入）："),tag+"-out")
    else: o=None
    tcp=port_prompt(nodes,"TCP",host)
    vi,vs=reality_entry(tag+"-vless",tcp,host)
    vs["public_port"]=mapped_port(tcp,addresses)
    n={"name":name,"auto_seq":auto_seq,"kind":"中转" if relay else "本机","addresses":addresses,
       "inbounds":[vi],"share":[vs]}
    if o: n["outbound"]=o
    else:
        udp=port_prompt(nodes+[n],"UDP",host)
        hi,hs=hy_entry(tag+"-hy2",udp,host)
        hs["public_port"]=mapped_port(udp,addresses)
        n["inbounds"].append(hi); n["share"].append(hs)
    apply(nodes,nodes+[n])
    print("\n创建成功，旧节点全部保留。请放行以下入口端口（云安全组/防火墙）：")
    for i in n["inbounds"]:
        print(("TCP" if i["type"]=="vless" else "UDP"),i["listen_port"])
    print(*links(n),sep="\n")
    if not relay: print("HY2 为自签名证书，使用支持 pinSHA256 的客户端验证指纹。")
    print("公网连通及落地访问仍需由客户端实测。")

def list_nodes(nodes, details=False):
    if not nodes: print("暂无节点"); return
    for i,n in enumerate(nodes,1):
        if n.get("kind")=="AI":
            out=n["outbound"]
            print(f"{i}. AI 分流 | {out['server']}:{out['server_port']} | 通过菜单 6 管理")
            continue
        ports=" / ".join(x["type"]+":"+str(x["listen_port"]) for x in n["inbounds"])
        print(f"{i}. {n['name']} | {n['kind']} | {ports}")
        if details: print(*links(n),sep="\n")

def verify_ai_rules():
    print("正在下载并校验 MetaCubeX 海外 AI 规则库……",flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        p=pathlib.Path(folder)
        run("curl","-fsSL","--connect-timeout","10","--max-time","30",AI_RULE_URL,"-o",str(p/"ai.srs"))
        run(CORE,"rule-set","decompile",str(p/"ai.srs"),"-o",str(p/"ai.json"))
        rule=json.loads((p/"ai.json").read_text())
        if not rule.get("rules"): raise ValueError("AI 规则库为空")
    print("AI 规则库校验通过。")

def ai_menu(nodes):
    current=next((n for n in nodes if n.get("kind")=="AI"),None)
    if current:
        out=current["outbound"]
        print(f"当前 AI 落地：{out['server']}:{out['server_port']}")
    else:
        print("AI 分流：未启用")
    print("规则库：MetaCubeX category-ai-!cn / 24h 自动更新")
    print("1. 启用或更换 AI 落地 VLESS")
    print("2. 关闭 AI 分流")
    print("0. 返回")
    choice=input("请选择：").strip()
    rest=[n for n in nodes if n.get("kind")!="AI"]
    if choice=="1":
        if not any(n.get("kind")=="本机" for n in rest):
            raise ValueError("请先使用选项 1 创建本机节点")
        out=parse_vless(getpass.getpass("粘贴 AI 落地完整 VLESS 链接（隐藏输入）："),AI_TAG)
        verify_ai_rules()
        policy={"name":"AI 分流","kind":"AI","inbounds":[],"addresses":{},"share":[],"outbound":out}
        apply(nodes,rest+[policy])
        print("AI 分流已启用：本机 VLESS/HY2 命中海外 AI 域名库时走落地，其他直出。")
        print("原有全流量中转节点及分享链接保持不变；请实测 AI 访问。")
    elif choice=="2":
        if not current:
            print("AI 分流未启用"); return
        if input("确认关闭 AI 分流并恢复本机直出？[y/N]：").lower()=="y":
            apply(nodes,rest)
            print("AI 分流已关闭，原节点链接不变。")
    elif choice!="0":
        print("无效选项")

def menu():
    recover()
    while True:
        nodes=load()
        print(f"\n====== SingBox-txdev {VERSION} ======")
        print("1. 一键搭建本机 VLESS + HY2（IPv4/IPv6）")
        print("2. 新增 VLESS Reality 中转节点")
        print("3. 查看所有节点与链接")
        print("4. 删除指定节点")
        print("5. 查看服务状态")
        print("6. AI 域名库分流（指定 VLESS 落地）")
        print("0. 退出")
        try:
            choice=input("请选择：").strip()
            if choice=="1": new_node(nodes)
            elif choice=="2": new_node(nodes,True)
            elif choice=="3": list_nodes(nodes,True)
            elif choice=="4":
                list_nodes(nodes)
                if not nodes: continue
                i=int(input("输入删除序号（0取消）："))
                if i==0: continue
                if not 1<=i<=len(nodes): raise ValueError("序号无效")
                if input("确认删除 "+nodes[i-1]["name"]+"？[y/N]：").lower()=="y":
                    apply(nodes,nodes[:i-1]+nodes[i:]); print("已删除，其他节点保留")
            elif choice=="5": service("status")
            elif choice=="6": ai_menu(nodes)
            elif choice=="0": return
            else: print("无效选项")
        except (EOFError,KeyboardInterrupt): print("\n已退出"); return
        except subprocess.CalledProcessError: print("命令执行失败，请查看上方错误。")
        except Exception as e: print("操作失败：",e)

if __name__=="__main__":
    if os.geteuid()!=0: raise SystemExit("请使用 root 运行")
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with open(ROOT/"manager.lock","w") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise SystemExit("另一个管理进程正在运行")
        menu()
