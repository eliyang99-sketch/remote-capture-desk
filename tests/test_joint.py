import threading
import pytest
from capturedesk.joint import ReadyGroup,device_time,merge
from capturedesk.models import Server,CaptureOptions,Task
from capturedesk.remote import file_hash


def test_clock():
    assert device_time("13:25:10 Jakarta Thu, Dec 17, 2026")==device_time("06:25:10 UTC Thu, Dec 17, 2026")
    assert device_time("unknown") is None


def test_barrier():
    g=ReadyGroup(2)
    event=threading.Event()
    def participant():
        g.wait()
        event.set()
    t=threading.Thread(target=participant)
    t.start()
    assert not event.wait(.03)
    g.wait()
    t.join(1)
    assert event.is_set()
    cancelled=ReadyGroup(2)
    cancelled.cancel()
    with pytest.raises(RuntimeError):cancelled.wait()


def test_merge(tmp_path,monkeypatch):
    import json
    from pathlib import Path
    items=[]
    tool=tmp_path/"mergecap.exe"
    tool.touch()
    for i in range(2):
        path=tmp_path/f"报文{i}.pcap"
        path.write_bytes(bytes.fromhex("d4c3b2a1"))
        t=Task.create(Server(name="<A>"),CaptureOptions(),"batch",str(tmp_path))
        t.local_file=str(path)
        t.sha256=file_hash(path)
        items.append(t)
    def fake(exe,args):
        assert args[:2]==["-I","none"]
        Path(args[5]).write_bytes(bytes.fromhex("0a0d0d0a"))
    monkeypatch.setattr("capturedesk.joint.run_external",fake)
    output=Path(merge(items,tmp_path,tool))
    assert output.exists()
    assert "&lt;A&gt;" in (output.parent/"抓包任务报告.html").read_text("utf8")
    assert json.loads((output.parent/"sources.json").read_text("utf8"))[1]["interface_id"]==1
    items[0].sha256="wrong"
    with pytest.raises(ValueError):merge(items,tmp_path,tool)
