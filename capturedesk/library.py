"""Portable templates and explicitly allowlisted device profiles."""
import json
from dataclasses import asdict
from pathlib import Path
from .models import CaptureOptions, Server
from .rgos_options import capture_arguments

# A single RGOS rule cannot faithfully express BPF disjunction.
BUILTINS = {
    "DHCP": ("udp and (port 67 or port 68)", None),
    "DHCPv6": ("ip6 and udp and (port 546 or port 547)", None),
    "ARP": ("arp", {"etype":"0x806"}),
    "DNS": ("(udp or tcp) and port 53", None),
    "ICMP": ("icmp", {"v4_protocol":"icmp"}),
    "ICMPv6": ("icmp6", {"v6_protocol":"icmpv6"}),
    "LLDP": ("ether proto 0x88cc", {"etype":"0x88cc"}),
    "RADIUS": ("udp and (port 1812 or port 1813)", None),
    "802.1X": ("ether proto 0x888e", {"etype":"0x888e"}),
    "CAPWAP": ("udp and (port 5246 or port 5247)", None),
}
PROFILE = ("name","host","port","username","auth","privilege","interface","device_type","remote_base","direction","receiver_ip")


def templates(custom):
    return {**{name:dict(bpf=b,filters=f) for name,(b,f) in BUILTINS.items()},**custom}


def validate_template(value):
    if not isinstance(value,dict) or set(value)!={"bpf","filters"} or not isinstance(value["bpf"],str):
        raise ValueError("模板格式错误")
    expr=CaptureOptions(mode="bpf",expression=value["bpf"]).base_filter()
    fields=value["filters"]
    if fields is not None:
        if not isinstance(fields,dict) or not fields or any(not isinstance(v,str) or not v.strip() for v in fields.values()):
            raise ValueError("设备过滤条件不能为空")
        capture_arguments(dict(filters=fields))
    if not expr and not fields:
        raise ValueError("请至少设置一种过滤条件")
    return dict(bpf=expr,filters=fields)


def export_data(servers,groups,custom,stars):
    return dict(format="CaptureDesk/1",devices=[{**{k:getattr(s,k) for k in PROFILE},"group":groups.get(s.id,"")} for s in servers],
                templates={k:validate_template(v) for k,v in custom.items()},favorites=list(stars))


def load_data(path):
    if Path(path).stat().st_size>2_000_000:
        raise ValueError("文件过大")
    data=json.loads(Path(path).read_text("utf-8-sig"))
    if data.get("format")!="CaptureDesk/1":
        raise ValueError("无法识别导入文件")
    servers=[]
    for entry in data.get("devices",[]):
        if set(entry)!=set(PROFILE)|{"group"} or type(entry["port"])!=int or any(not isinstance(v,str) for k,v in entry.items() if k!="port"):
            raise ValueError("设备字段错误")
        s=Server(**{k:entry[k] for k in PROFILE})
        if s.auth=="key":
            s.key_path="需重新选择"
        s.validate()
        s.key_path=""
        servers.append((s,entry["group"]))
    custom={}
    for name,value in data.get("templates",{}).items():
        if not name.strip() or name in BUILTINS:
            raise ValueError("模板名无效或与内置模板重名")
        custom[name]=validate_template(value)
    stars=[s for s in data.get("favorites",[]) if s in templates(custom)]
    return servers,custom,stars


def stats(t):
    dev=t.server.get("device_type")=="rgos"
    limit=t.options.get("device",{}).get("minutes",1)*60 if dev else t.options.get("duration",0)
    packets=t.device.get("packets_seen")
    rate=t.device.get("download_bps")
    speed=f"{rate/1024:.1f} KiB/s" if rate else "—"
    capture=f"{packets/t.elapsed:.1f} 包/s" if packets is not None and t.elapsed else (
        f"{t.size/t.elapsed/1024:.1f} KiB/s" if t.size and t.elapsed else "—")
    left=f"{max(0,limit-t.elapsed)} 秒" if t.state=="抓包中" else "—"
    return f"{t.state} · 已抓 {packets if packets is not None else '—'} 包 · 剩余 {left} · 平均抓包 {capture} · 平均下载 {speed}"
