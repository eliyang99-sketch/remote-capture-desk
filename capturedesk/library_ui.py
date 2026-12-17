"""Reusable capture presets; credentials and takeover approvals are never portable."""
import json
from dataclasses import asdict,replace
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QInputDialog,QFileDialog,QMessageBox,QLineEdit,QComboBox,QMenu,QPushButton
from .models import CaptureOptions, identifier
from .library import templates,validate_template,export_data,load_data,BUILTINS
from .rgos_options import capture_arguments


def install(w,row,left):
    w.custom=w.store.setting("templates",{})
    w.stars=w.store.setting("stars",[])
    w.groups=w.store.setting("groups",{})
    w.plans=w.store.setting("plans",{})
    w.template_name=""
    w.unsupported=set()
    w.search=QLineEdit()
    w.search.setPlaceholderText("搜索名称或 IP")
    from .ui import QComboBox as StyledCombo
    w.group=StyledCombo()
    w.group.setMinimumWidth(110)
    w.group.currentIndexChanged.connect(lambda:filter_rows(w))
    w.search.textChanged.connect(lambda:filter_rows(w))
    def menu(label,items):
        b=QPushButton(label)
        m=QMenu(b)
        for text,fn in items:
            def invoke(checked=False,action=fn):
                try:action(w)
                except Exception as e:QMessageBox.warning(w,"操作未完成",str(e))
            m.addAction(text,invoke)
        b.setMenu(m)
        return b
    from PySide6.QtWidgets import QHBoxLayout
    line=QHBoxLayout()
    for widget in (w.search,w.group,menu("设备",[
            ("勾选可见设备",lambda w:mark(w,True)),("清空全部勾选",lambda w:mark(w,False)),
            ("为勾选设备分组",assign),("复制当前设备",duplicate),("导入设备及模板",read),("导出设备及模板",write)]),
            menu("模板与方案",[("应用模板",apply_template),("保存当前过滤为模板",save_template),
            ("收藏 / 取消收藏",favorite),("复制模板",duplicate_template),("保存抓包方案",save_plan),("加载抓包方案",load_plan),
            ("仅导出模板",lambda w:write(w,False)),("导入模板",lambda w:read(w,False))])):
        line.addWidget(widget)
    left.addLayout(line)
    refresh(w)


def refresh(w):
    current=w.group.currentData()
    w.group.blockSignals(True)
    w.group.clear()
    for title,value in [("全部分组",""),("最近使用","recent"),("未分组","none")]:
        w.group.addItem(title,value)
    for name in sorted(set(w.groups.values())-{""}):
        w.group.addItem(name,"g:"+name)
    w.group.setCurrentIndex(max(0,w.group.findData(current)))
    w.group.blockSignals(False)
    filter_rows(w)


def filter_rows(w):
    key=w.group.currentData()
    text=w.search.text().strip().casefold()
    recent=w.store.setting("recent",[])
    for i,s in enumerate(w.servers):
        group=w.groups.get(s.id,"")
        visible=(not key or key=="recent" and s.id in recent or key=="none" and not group or key=="g:"+group)
        visible=visible and text in (s.name+" "+s.host).casefold()
        w.server_table.setRowHidden(i,not visible)
        if not visible and w.server_table.item(i,0):
            w.server_table.item(i,0).setCheckState(Qt.CheckState.Unchecked)


def mark(w,checked):
    for i in range(len(w.servers)):
        if not checked or not w.server_table.isRowHidden(i):
            w.server_table.item(i,0).setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)


def checked_ids(w):
    ids=[s.id for i,s in enumerate(w.servers) if w.server_table.item(i,0).checkState()==Qt.CheckState.Checked]
    if not ids:raise ValueError("请先勾选设备")
    return ids


def assign(w):
    ids=checked_ids(w)
    name,ok=QInputDialog.getText(w,"设备分组","组名，留空移出分组")
    if ok:
        w.groups.update(dict.fromkeys(ids,name.strip()))
        w.store.set_setting("groups",w.groups)
        refresh(w)
        w.render_servers()


def duplicate(w):
    from .ui import ServerDialog
    idx=w.server_table.currentRow()
    if idx<0:raise ValueError("请选择设备行")
    source=w.servers[idx]
    dialog=ServerDialog(w,replace(source,id=identifier(),name=source.name+" 副本",key_path="",capabilities={}))
    if dialog.exec():
        w.servers.append(dialog.server)
        w.store.save_servers(w.servers)
        w.render_servers()


def write(w,devices=True):
    path,_=QFileDialog.getSaveFileName(w,"导出无凭据配置","CaptureDesk.json","JSON (*.json)")
    if path:
        value=export_data(w.servers if devices else [],w.groups,w.custom,w.stars)
        with Path(path).open("x",encoding="utf8") as f:json.dump(value,f,ensure_ascii=False,indent=2)


def read(w,devices=True):
    path,_=QFileDialog.getOpenFileName(w,"导入配置","","JSON (*.json)")
    if not path:return
    servers,custom,stars=load_data(path)
    if not devices:servers=[]
    if any(k in w.custom and w.custom[k]!=v for k,v in custom.items()):raise ValueError("同名模板内容不同，请先改名")
    if QMessageBox.question(w,"确认导入",f"追加 {len(servers)} 台设备及 {len(custom)} 个模板？导入后需重新配置凭据。")!=QMessageBox.StandardButton.Yes:return
    for server,group in servers:
        w.groups[server.id]=group
        w.servers.append(server)
    w.custom.update(custom)
    w.stars=sorted(set(w.stars+stars))
    w.store.save_servers(w.servers)
    for k,v in [("groups",w.groups),("templates",w.custom),("stars",w.stars)]:w.store.set_setting(k,v)
    w.render_servers()
    refresh(w)


def choose(w,plans=False):
    items=w.plans if plans else templates(w.custom)
    names=sorted(items,key=lambda x:(x not in w.stars,x))
    if not names:raise ValueError("尚未保存方案")
    labels=[("★ " if n in w.stars else "")+n+("  [仅 Linux]" if not plans and items[n]["filters"] is None else "") for n in names]
    label,ok=QInputDialog.getItem(w,"选择方案" if plans else "选择模板","名称",labels,0,False)
    return names[labels.index(label)] if ok else None


def favorite(w):
    n=choose(w)
    if n:
        if n in w.stars:w.stars.remove(n)
        else:w.stars.append(n)
        w.store.set_setting("stars",w.stars)


def save(w,value,plan=False):
    n,ok=QInputDialog.getText(w,"保存方案" if plan else "保存模板","新名称")
    if not ok:return
    n=n.strip()
    if not n or n in (w.plans if plan else templates(w.custom)):raise ValueError("名称为空或已存在")
    target=w.plans if plan else w.custom
    target[n]=value
    w.store.set_setting("plans" if plan else "templates",target)


def duplicate_template(w):
    name=choose(w)
    if name:save(w,templates(w.custom)[name])


def save_template(w):
    opts=w.options()
    save(w,validate_template(dict(bpf=opts.base_filter(),filters=opts.device["filters"] or None)))


def apply_template(w):
    name=choose(w)
    if not name:return
    t=templates(w.custom)[name]
    w.mode.setCurrentIndex(1)
    w.bpf.setText(t["bpf"])
    w.unsupported=set()
    if not t["bpf"]:w.unsupported.add("linux")
    if not t["filters"]:w.unsupported.add("rgos")
    w.device_filters=dict(t["filters"] or {})
    w.device_summary.setText(name+" · "+(capture_arguments(dict(filters=w.device_filters))["filter_cli"] or "RGOS 单规则无法等价表达，请单独设置过滤条件"))
    w.template_name=name
    w.statusBar().showMessage("已应用模板 "+name+"，请在预览中核对过滤范围")


def save_plan(w):
    ids=checked_ids(w)
    opts=w.options()
    opts.device["takeover"]=False
    save(w,dict(ids=ids,strict=w.strict_batch.isChecked(),options=asdict(opts),blocked=list(w.unsupported),name=w.template_name),True)


def load_plan(w):
    name=choose(w,True)
    if not name:return
    plan=w.plans[name]
    if set(plan["ids"])-{s.id for s in w.servers}:raise ValueError("方案包含已删除设备，请重建")
    w.group.setCurrentIndex(0)
    w.search.clear()
    for i,s in enumerate(w.servers):
        w.server_table.item(i,0).setCheckState(Qt.CheckState.Checked if s.id in plan["ids"] else Qt.CheckState.Unchecked)
    o=CaptureOptions(**plan["options"])
    for field,val in [(w.duration,o.duration),(w.size,o.size_mib),(w.count,o.packet_count),
                      (w.device_minutes,o.device["minutes"]),(w.device_buffer,o.device["buffer_mb"]),(w.device_packets,o.device["packets"])]:
        field.setValue(val)
    w.mode.setCurrentIndex(w.mode.findData(o.mode))
    w.protocol.setCurrentIndex(w.protocol.findData(o.protocol))
    w.filter_host.setText(o.host)
    w.filter_port.setText(o.port)
    w.bpf.setText(o.expression)
    w.exclude.setChecked(o.exclude_ssh)
    w.strict_batch.setChecked(plan.get('strict',False))
    w.device_takeover.setChecked(False)
    w.device_filters=o.device["filters"]
    w.unsupported=set(plan["blocked"])
    w.template_name=plan["name"]
    w.device_summary.setText("方案 "+name+" · "+("设备过滤需重新设置" if "rgos" in w.unsupported else capture_arguments(o.device)["filter_cli"] or "全部报文"))
