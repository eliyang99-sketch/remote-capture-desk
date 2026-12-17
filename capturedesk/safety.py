"""Read-only checks and narrowly scoped per-device coordination."""
import hashlib
import json
import platform
import re
import shutil
import sys
import zipfile
from pathlib import Path
from PySide6.QtCore import QLockFile, QStandardPaths
from . import __version__
from .remote import quote
from .wireshark import find_wireshark


def device_lock(remote):
    peer = remote.client.get_transport().sock.getpeername()[0]
    root = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.GenericDataLocation)) / "RemoteCaptureDesk" / "locks"
    root.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(peer.encode()).hexdigest()
    lock = QLockFile(str(root / (key + ".lock")))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        raise RuntimeError("设备已由另一个任务或实例管理，或无法取得设备锁")
    return lock


def stop_reason(status, elapsed, config, exiting, manual):
    if status["running"]:
        return "exit" if exiting else "manual" if manual else "abnormal"
    if status.get("packets", 0) >= config.get("packets", 2147483647):
        return "packet_count"
    reason = status.get("stop_reason", "").lower()
    if "timeout" in reason or "time out" in reason or (
            reason in ("", "normal") and elapsed >= config.get("minutes", 60)*60 - 1):
        return "duration"
    return "abnormal"


def tools_report(saved):
    ws = find_wireshark(saved)
    lines = ["Wireshark  " + (ws or "未找到")]
    for tool in ("mergecap", "tshark", "capinfos"):
        path = Path(ws).with_name(tool + ".exe") if ws else None
        lines.append(tool + "  " + (str(path) if path and path.is_file() else shutil.which(tool) or "未找到"))
    return "\n".join(lines)


def environment(remote, options):
    remote.connect()
    info = remote.inspect()
    s = remote.server
    lines = ["SSH、命令与接口枚举通过", "接口  "+s.interface+(" 可用" if s.interface in info["interfaces"] else " 不存在")]
    if s.device_type == "linux":
        _, free, _ = remote.run("df -Pk "+quote(s.remote_base)+" | awk 'NR==2 {print $4}'")
        lines.append(f"剩余 {free} KiB，需 {(options.size_mib+64)*1024} KiB")
        bpf = options.effective_filter(info["connection"])
        remote.run(" ".join(map(quote,[info["executable"],"-i",s.interface,"-d","--",bpf])), elevated=True)
        return "\n".join(lines+["tcpdump 权限及过滤编译通过"])
    lines.extend([info["version"][:1400], "接口  "+", ".join(info["interfaces"]),
                  "能力  "+str(info["capabilities"]), info["status"]["raw"][:3000]])
    try:
        lines.append("剩余空间 "+str(remote.free_kib())+" KiB")
        remote.plan(options, info)
        lines.append("参数及旧配置预检通过，未执行接管")
    except Exception as e:
        lines.append("预检提示  "+str(e))
    try:
        remote.acquire_receiver()
        lines.append(f"TFTP  {remote.receiver.address[0]} UDP 69 监听成功")
        lines.append("反向回传  "+remote.probe_return())
    except Exception as e:
        lines.append("回传失败  "+str(e)+"，检查地址、端口、防火墙和反向路由")
    return "\n".join(lines)


def diagnostics(path, store):
    from PySide6 import __version__ as qt
    directory = store.root / "diagnostics"
    info = dict(version=__version__, python=platform.python_version(), system=platform.system(),
                os_version=platform.version(), qt=qt, frozen=getattr(sys,"frozen",False), tasks=[])
    # Never include values from credentials, configuration, raw exceptions or CLI output.
    stages = {"完成","失败","停止/清理待确认","已取回，待清理","取回失败，远端已清理","状态未知",
              "启动中","停止中","下载中","抓包中","检查环境","清理中","恢复中","校验中","连接中","下载失败"}
    for t in store.tasks():
        info["tasks"].append(dict(rgos=t.server.get("device_type")=="rgos", state=t.state if t.state in stages else "其他",
                                 error=bool(t.error), pending=t.pending_cleanup(), verified=bool(t.sha256),
                                 stopped=bool(t.device.get("stopped")), restored=t.device.get("takeover",{}).get("phase")=="restored"))
    info["logs"] = {}
    for name in ("runtime.log","native-crash.log","gui-hang.log"):
        file = directory/name
        if file.is_file():
            data = file.read_text("utf8",errors="replace")[-500000:]
            info["logs"][name] = dict(bytes=file.stat().st_size, hangs=data.count("gui_heartbeat_timeout"),
                frames=re.findall(r'capturedesk[\\/](ui|controller|rgos|remote|storage|tftp|wireshark)\.py", line (\d{1,5})',data)[-100:])
    with zipfile.ZipFile(path,"x",zipfile.ZIP_DEFLATED) as z:
        z.writestr("diagnostics.json",json.dumps(info,ensure_ascii=False,indent=2))
