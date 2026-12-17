import json
import pytest
from capturedesk import library as lib
from capturedesk.models import Server


def test_portable_profiles(tmp_path):
    s=Server(host="example",auth="key",key_path="secret",capabilities={"secret":True})
    data=lib.export_data([s],{s.id:"A"},{},["ARP"])
    assert "secret" not in json.dumps(data)
    path=tmp_path/"设备.json"
    path.write_text(json.dumps(data))
    devices,_,stars=lib.load_data(path)
    assert devices[0][0].id!=s.id and not devices[0][0].key_path and stars==["ARP"]
    data["devices"][0]["password"]="secret"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):lib.load_data(path)


@pytest.mark.parametrize("name",lib.BUILTINS)
def test_presets(name):
    value=lib.validate_template(lib.templates({})[name])
    if "port " in value["bpf"]:assert value["filters"] is None


def test_group_and_plan(tmp_path,monkeypatch):
    from PySide6.QtWidgets import QApplication
    from capturedesk.ui import MainWindow
    from capturedesk.storage import Store
    from capturedesk import library_ui as ui
    app=QApplication.instance() or QApplication([])
    store=Store(tmp_path)
    store.save_servers([Server(name="A",host="a"),Server(name="B",host="b")])
    w=MainWindow(store)
    w.search.setText("B")
    ui.mark(w,True)
    assert ui.checked_ids(w)==[w.servers[1].id]
    monkeypatch.setattr(ui,"choose",lambda win,plans=False:"test" if plans else "DHCP")
    ui.apply_template(w)
    assert "rgos" in w.unsupported
    monkeypatch.setattr(ui.QInputDialog,"getText",lambda *args:("test",True))
    w.device_takeover.setChecked(True)
    ui.save_plan(w)
    ui.mark(w,False)
    ui.load_plan(w)
    assert "rgos" in w.unsupported and not w.device_takeover.isChecked()
    assert ui.checked_ids(w)==[w.servers[1].id]
    w.close()
