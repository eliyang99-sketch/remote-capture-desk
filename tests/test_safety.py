import threading
import zipfile
import pytest
from capturedesk.safety import diagnostics, stop_reason
from capturedesk.controller import Controller
from capturedesk.models import Server, Secrets, Task, CaptureOptions
from capturedesk.rgos import RgosRemote
from capturedesk.storage import Store


@pytest.mark.parametrize("running,elapsed,count,exit,expected",[
    (True,2,0,True,"exit"),(True,2,0,False,"manual"),(False,60,2,False,"duration"),
    (False,3,10,False,"packet_count"),(False,1,0,False,"abnormal")])
def test_reason(running,elapsed,count,exit,expected):
    assert stop_reason(dict(running=running,packets=count),elapsed,dict(minutes=1,packets=10),exit,True)==expected


def test_old_hash():
    r = RgosRemote.__new__(RgosRemote)
    r.command=lambda cmd,**kw:"File does not exist"
    assert r.old_digest("tmp:a") is None
    r.command=lambda cmd,**kw:"Permission denied"
    with pytest.raises(ValueError):r.old_digest("tmp:a")
    r.path_info=lambda path:{"exact":1}
    with pytest.raises(ValueError):r.old_digest("tmp:a")
    r.command=lambda cmd,**kw:"a"*32
    assert r.old_digest("tmp:a")=="a"*32


def test_diagnostics(tmp_path):
    store=Store(tmp_path)
    t=Task.create(Server(name="private"),CaptureOptions(),"private","private")
    t.error="private"
    store.save_task(t)
    diagnostics(tmp_path/"out.zip",store)
    with zipfile.ZipFile(tmp_path/"out.zip") as z:
        assert b"private" not in z.read("diagnostics.json")


@pytest.mark.parametrize("stage",["configure","launch","download","cleanup"])
def test_drain(tmp_path,stage):
    c=Controller(Store(tmp_path),None,lambda _:None)
    t=Task.create(Server(host="192.0.2.1",device_type="rgos"),CaptureOptions(),"lab",str(tmp_path))
    order=[]
    def phase(name):
        order.append(name)
        if stage==name:c.draining.set()
    class Device:
        def connect(self):pass
        def inspect(self):return {}
        def prepare_intent(self,t,info):t.device={"intent":True}
        def configure(self,t,persist):phase("configure")
        def launch(self,t):phase("launch")
        def check_owner(self,t):return {"running":stage=="launch"}
        def stop(self,t):t.device["stopped"]=True;phase("stop")
        def download(self,t,progress,cancelled):
            phase("download")
            assert not cancelled()
            return "local","sha"
        def reconnect(self):pass
        def cleanup(self,t,persist):phase("cleanup");t.device["cleanup"]="done"
        def close(self):pass
    c.remote_factory=lambda *_:Device()
    c._device_work(t,Secrets(),threading.Event(),False)
    assert order==(["configure","cleanup"] if stage=="configure" else ["configure","launch","stop","download","cleanup"])
    assert t.state==("已取消" if stage=="configure" else "完成")
    c.close()
def test_paged_command_help():
    class Channel:
        def __init__(self): self.parts = [b"etype\n--More--"]
        def recv_ready(self): return bool(self.parts)
        def recv(self,n): return self.parts.pop(0)
        def send(self,data):
            if data==" ":self.parts.append(b"v4_protocol\nAC#packet capture rule cd_probe filter ")
    r=RgosRemote.__new__(RgosRemote)
    r.channel=Channel()
    r.prompt="AC#"
    r.read=lambda _:None
    assert "v4_protocol" in r.help("packet capture rule cd_probe filter")


def test_master_file_requires_exact_id():
    s=Server(host="ac",device_type="rgos",remote_base="tmp:",interface="control-plane")
    t=Task.create(s,CaptureOptions(),"b",".")
    n="cd"+t.id[:8]
    t.device=dict(file="tmp:"+n+".pcap",rule=n,point=n,alternate="tmp:1-"+n+".pcap",configuring="file")
    r=RgosRemote.__new__(RgosRemote)
    r.server=s
    r.current=lambda:dict(file=t.device["alternate"],rules=set(),points=set(),running=False)
    r.check_owner(t)
    assert t.device["master_file"]
    t.device["alternate"]="tmp:1-other.pcap"
    with pytest.raises(RuntimeError):r.check_owner(t)
