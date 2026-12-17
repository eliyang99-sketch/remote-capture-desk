"""Opt-in lab verification. Requires a dedicated directory and previously trusted SSH key."""
import os
from PySide6.QtCore import QTimer
from .models import Server, Secrets, CaptureOptions, Task


def start(window, app, host):
    root = window.store.root
    if window.servers or window.tasks or not (root/"known_hosts").is_file():
        raise ValueError("实机自检需独立空目录及预先核实的 known_hosts")
    window.host_keys.confirm = lambda *_: False
    secret = Secrets(password=os.environ.pop("CAPTURE_TEST_PASSWORD"))
    server = Server(name="RGOS 自检", host=host, username="admin", device_type="rgos",
                    remote_base="tmp:", interface="control-plane")
    task = Task.create(server,CaptureOptions(device=dict(minutes=1,packets=64,buffer_mb=2,
                       filters={"v4_protocol":"icmp"})), "lab", str(root/"报文"))
    window.controller.submit(task,secret)
    timer = QTimer(window)
    def tick():
        if not window.controller.active_ids():
            timer.stop()
            app.exit(0 if task.local_file and task.state=="完成" and not task.pending_cleanup() else 2)
        elif task.state=="抓包中" and task.elapsed>=3:
            window.controller.begin_exit()
    timer.timeout.connect(tick)
    timer.start(150)
    return timer
