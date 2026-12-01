from __future__ import annotations

import json
import os
import shutil
import sqlite3
import struct
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sysdiag_forensics.tracev3 import lz4_literal_compress

DIRNAME = "sysdiagnose_2026.03.04_10-00-00+0300_iPhone-OS_iPhone_22G100"
PS_HEADER = "USER   UID PRSNA   PID  PPID        F  %CPU %MEM PRI NI      VSZ    RSS WCHAN    TT  STAT STARTED      TIME COMMAND\n"
SYS_IMAGES = ["/usr/lib/dyld", "/System/Library/Frameworks/Foundation.framework/Foundation"]


def ps_line(user, pid, cmd):
    return f"{user:6} 0     -  {pid:5} 1 4004 0.0 0.1 31 0 4000000 9000 - ?? Ss 9:00AM 0:01.00 {cmd}\n"


def ips(proc, path, ts, images, bug_type="309", os_ver="iPhone OS 18.6.2 (22G100)"):
    header = {"app_name": proc, "timestamp": ts, "bug_type": bug_type, "os_version": os_ver, "name": proc}
    body = {"procName": proc, "procPath": path, "modelCode": "iPhone15,2", "captureTime": ts,
            "usedImages": [{"name": os.path.basename(p), "path": p} for p in images]}
    return json.dumps(header) + "\n" + json.dumps(body, indent=1)


def tracev3_blob(text: bytes) -> bytes:
    comp = lz4_literal_compress(text)
    cs = b"bv41" + struct.pack("<II", len(text), len(comp)) + comp + b"bv4$"
    chunk = struct.pack("<IIQ", 0x600D, 0, len(cs)) + cs
    chunk += b"\0" * ((8 - len(cs) % 8) % 8)
    header = struct.pack("<IIQ", 0x1000, 0x11, 8) + b"\0" * 8
    return header + chunk


def _write(root: str, rel: str, data) -> None:
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with open(path, "wb") as fh:
        fh.write(data)


def build(root: str, infected: bool) -> None:
    ps = (PS_HEADER + ps_line("root", 1, "/sbin/launchd") + ps_line("mobile", 300, "/usr/sbin/mediaplaybackd")
          + ps_line("mobile", 301, "/Applications/MobileSafari.app/MobileSafari")
          + ps_line("mobile", 302, "/private/var/containers/Bundle/Application/ABC/My App.app/My App"))
    if infected:
        ps += ps_line("root", 666, "/private/var/db/com.apple.xpc.roleaccountd.staging/roleaboutd")
        ps += ps_line("root", 667, "/private/var/tmp/updaterd -d")
    _write(root, "ps.txt", ps)

    sd = "remaining client pid: 120 (/usr/libexec/backboardd)\nSIGTERM: [1772000000]\n"
    if infected:
        sd += "remaining client pid: 999 (/private/var/db/com.apple.xpc.roleaccountd.staging/bh)\nSIGTERM: [1773000000]\n"
    _write(root, "system_logs.logarchive/Extra/shutdown.log", sd)

    _write(root, "crashes_and_spins/MobileSafari-2026-03-01-101000.ips",
           ips("MobileSafari", "/Applications/MobileSafari.app/MobileSafari", "2026-03-01 10:10:00.00 +0300", SYS_IMAGES))
    if infected:
        _write(root, "crashes_and_spins/com.apple.WebKit.GPU-2026-03-02-120000.ips",
               ips("com.apple.WebKit.GPU",
                   "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.GPU.xpc/com.apple.WebKit.GPU",
                   "2026-03-02 12:00:00.00 +0300", SYS_IMAGES))
        _write(root, "crashes_and_spins/mediaplaybackd-2026-03-02-120500.ips",
               ips("mediaplaybackd", "/usr/sbin/mediaplaybackd", "2026-03-02 12:05:00.00 +0300",
                   SYS_IMAGES + ["/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"]))
        _write(root, "crashes_and_spins/powerd-2026-03-03-090000.ips",
               ips("powerd", "/usr/libexec/powerd", "2026-03-03 09:00:00.00 +0300",
                   SYS_IMAGES + ["/private/var/mobile/Library/Caches/libplasma.dylib"]))
        _write(root, "logs/Networking/netinfo.txt",
               "conn to static.cdncounter.net:443 established\n"
               "Sandbox: BankApp(412) deny(1) file-read-metadata /private/var/jb/usr/bin/su\n")

    tv_text = b"Safari loaded https://example.com/ ok\n"
    if infected:
        tv_text += (b"<PlasmaLogger> CorePayload init; POST https://sqwas.shapelie.com:8881/upload X-Device-UUID: ${uuid}\n"
                    b"mkdir /tmp/3f2504e0-4f89-41d3-9a0c-0305e82c3301.12345/STORAGE\n")
    _write(root, "system_logs.logarchive/Persist/0000000000000001.tracev3", tracev3_blob(tv_text))

    db_path = os.path.join(root, "logs", "powerlogs", "powerlog_2026-03-02.PLSQL")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    db = sqlite3.connect(db_path)
    try:
        db.execute("CREATE TABLE PLProcessMonitorAgent_EventPoint_ProcessExit (ID INTEGER, ProcessName TEXT, ProcessPath TEXT)")
        db.execute("INSERT INTO PLProcessMonitorAgent_EventPoint_ProcessExit VALUES (1,'mediaplaybackd','/usr/sbin/mediaplaybackd')")
        if infected:
            db.execute("INSERT INTO PLProcessMonitorAgent_EventPoint_ProcessExit VALUES (2,'msgacntd','/private/var/db/msgacntd')")
        db.commit()
    finally:
        db.close()


def pack(src_parent: str, dirname: str, out: str) -> None:
    with tarfile.open(out, "w:gz") as tf:
        tf.add(os.path.join(src_parent, dirname), arcname=dirname)


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "samples"
    os.makedirs(outdir, exist_ok=True)
    for name, inf in (("infected", True), ("clean", False)):
        tmp = tempfile.mkdtemp()
        try:
            build(os.path.join(tmp, DIRNAME), inf)
            out = os.path.join(outdir, f"{name}.tar.gz")
            pack(tmp, DIRNAME, out)
            print("written", out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
