"""Batch readiness, clock observations and non-destructive PCAPNG export."""
from datetime import datetime
import html
import json
from pathlib import Path
import re
import threading
import time
import uuid
from .remote import file_hash
from .wireshark import run_external


class ReadyGroup:
    """Abort all waiters on preparation failure. Never promise atomic remote launch."""
    def __init__(self,count):
        self.gate=threading.Barrier(count,timeout=120)
        self.released=threading.Event()

    def cancel(self):
        if not self.released.is_set():
            self.gate.abort()

    def wait(self):
        try:
            self.gate.wait()
            self.released.set()
        except threading.BrokenBarrierError as error:
            raise RuntimeError("同批设备准备失败、取消或等待超过 120 秒，本机未启动") from error


def device_time(text):
    match=re.search(r"(\d\d:\d\d:\d\d)\s+(UTC|GMT|Jakarta|[+-]\d\d:?\d\d)\s+[A-Za-z]+,\s+([A-Za-z]{3})\s+(\d+),\s+(\d{4})",text)
    if not match:return None
    clock,zone,month,day,year=match.groups()
    zone={"UTC":"+0000","GMT":"+0000","Jakarta":"+0700"}.get(zone,zone)
    m="Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(month)+1
    return datetime.strptime(f"{year}-{m}-{day} {clock} {zone}","%Y-%m-%d %H:%M:%S %z").timestamp()


def observe(remote,t):
    if not hasattr(remote,"client"):return
    before=time.time()
    if t.server.get("device_type")=="rgos":
        stamp=device_time(remote.command("show clock",check=False))
    else:
        _,out,_=remote.run("date +%s",check=False)
        stamp=int(out) if out.isdigit() else None
    after=time.time()
    if stamp is not None:
        t.device["clock_offset"]=round(stamp+.5-(before+after)/2,3)
        t.device["clock_error"]=round(.5+(after-before)/2,3)


def timing(t):
    d=t.device
    offset=d.get("clock_offset")
    skew=f"{offset:+.3f} ± {d.get('clock_error',0):.3f} 秒" if offset is not None else "未测量"
    return f"设备启动 {d.get('device_start') or '未报告'} · 本机发令 {d.get('sent') or '—'} · 时钟偏差 {skew}"


def merge(tasks,folder,wireshark):
    tool=Path(wireshark).with_name("mergecap.exe")
    if not tool.is_file():raise FileNotFoundError("未找到 Wireshark 同目录下的 mergecap.exe")
    if len(tasks)<2:raise ValueError("请至少选择两个已下载的 pcap")
    sources=[]
    paths=[]
    for i,t in enumerate(tasks):
        path=Path(t.local_file).resolve()
        if not path.is_file() or path in paths or not t.sha256 or file_hash(path)!=t.sha256:
            raise ValueError(f"{t.server['name']} 文件缺失、重复或 SHA-256 不匹配")
        with path.open("rb") as stream:
            if stream.read(4).hex() not in {"d4c3b2a1","a1b2c3d4","4d3cb2a1","a1b23c4d"}:
                raise ValueError("仅支持单接口经典 pcap 来源")
        paths.append(path)
        sources.append(dict(interface_id=i,device=t.server["name"],host=t.server["host"],interface=t.server["interface"],
                            task=t.id,batch=t.batch,file=str(path),sha256=t.sha256,timing=timing(t),filter=t.effective_filter,
                            duration=t.elapsed,reason=t.reason))
    root=Path(folder)/("合并_"+datetime.now().strftime("%Y%m%d_%H%M%S")+"_"+uuid.uuid4().hex[:8])
    root.mkdir(parents=True,exist_ok=False)
    output=root/"merged.pcapng"
    part=root/"merged.part"
    run_external(tool,["-I","none","-F","pcapng","-w",str(part.resolve()),*[str(p) for p in paths]])
    with part.open("rb") as stream:
        if stream.read(4).hex()!="0a0d0d0a":raise ValueError("无效的 PCAPNG 输出")
    (root/"sources.json").write_text(json.dumps(sources,ensure_ascii=False,indent=2),encoding="utf8")
    rows=[]
    for s in sources:
        values=[s["interface_id"],s["device"],s["host"],s["interface"],s["batch"],s["timing"],s["duration"],s["reason"],s["file"],s["sha256"]]
        rows.append("<tr>"+"".join("<td>"+html.escape(str(x))+"</td>" for x in values)+"</tr>")
    report="""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>抓包任务报告</title>
<style>body{font:15px "Microsoft YaHei",sans-serif;color:#183663;margin:32px}table{border-collapse:collapse}td,th{padding:10px;border:1px solid #ccdaed;overflow-wrap:anywhere}th{background:#eaf1fc}</style>
<h1>抓包任务报告</h1><p>按原始时间戳合并，未校时。请在 Wireshark 用 frame.interface_id 核对来源。设备时钟偏差相对于本机。</p>
<table><tr>"""+"".join("<th>"+h+"</th>" for h in ["接口 ID","设备","地址","接口","批次","时间","秒","停止原因","源文件","SHA-256"])+"</tr>"+"".join(rows)+"</table></html>"
    (root/"抓包任务报告.html").write_text(report,encoding="utf8")
    part.rename(output)
    return str(output)
