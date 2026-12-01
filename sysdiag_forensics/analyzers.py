from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import plistlib
import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from .ioc import IOCDatabase, Indicator
from .models import DeviceInfo, Finding
from . import tracev3


@dataclass
class FileEntry:
    rel: str
    path: str
    size: int


@dataclass
class Context:
    root: str
    iocs: IOCDatabase
    progress: Callable[[str, float], None]
    is_cancelled: Callable[[], bool]
    deep_logs: bool = False
    extra_logs: list[str] = field(default_factory=list)
    device: DeviceInfo = field(default_factory=DeviceInfo)
    files: list[FileEntry] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def index(self) -> None:
        self.files = []
        for dirpath, _dirs, filenames in os.walk(self.root):
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    size = os.path.getsize(p)
                except OSError:
                    continue
                rel = os.path.relpath(p, self.root).replace("\\", "/")
                self.files.append(FileEntry(rel, p, size))
        self.stats["files_total"] = len(self.files)
        self.stats["bytes_total"] = sum(f.size for f in self.files)

    def find(self, pred: Callable[[FileEntry], bool]) -> list[FileEntry]:
        return [f for f in self.files if pred(f)]


class Cancelled(Exception):
    pass


def _check_cancel(ctx: Context) -> None:
    if ctx.is_cancelled():
        raise Cancelled()


SYSTEM_EXEC_PREFIXES = (
    "/System/", "/usr/", "/sbin/", "/bin/", "/Applications/", "/Developer/",
    "/private/preboot/", "/private/var/containers/Bundle/", "/private/var/staged_system_apps/",
    "/AppleInternal/",
)
STRONG_SUSPICIOUS_PREFIXES = (
    "/private/var/tmp/", "/private/tmp/", "/private/var/db/", "/private/var/root/",
    "/private/var/mobile/Library/", "/private/var/mobile/Media/", "/private/var/jb/",
    "/private/var/containers/Shared/", "/private/var/folders/", "/private/var/mobile/Containers/Data/",
)
DAEMON_IMAGE_PREFIXES = ("/System/", "/usr/", "/private/preboot/", "/Developer/", "/AppleInternal/")


def norm_path(p: str) -> str:
    p = p.strip().strip('"')
    if p.startswith("/var/"):
        p = "/private" + p
    elif p.startswith("/tmp/"):
        p = "/private/var/tmp/" + p[5:]
    elif p.startswith("/private/tmp/"):
        p = "/private/var/tmp/" + p[13:]
    return p


def classify_exec_path(path: str) -> Optional[str]:
    if not path.startswith("/"):
        return None
    p = norm_path(path)
    if p.startswith(SYSTEM_EXEC_PREFIXES):
        return None
    if p.startswith(STRONG_SUSPICIOUS_PREFIXES):
        return "high"
    return "medium"


def proc_basename(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith("("):
        return cmd.strip("()")
    if cmd.startswith("/"):
        tail = cmd.rsplit("/", 1)[-1]
        return tail.split(" ")[0] if " -" in tail or tail.count(" ") > 2 else tail
    return cmd.split(" ")[0]


def _printable(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "·" for c in b)


def _iter_text_lines(path: str, max_bytes: int = 64 * 1024 * 1024) -> Iterable[str]:
    with open(path, "rb") as fh:
        data = fh.read(max_bytes)
    for line in data.decode("utf-8", errors="replace").splitlines():
        yield line


_DIRNAME_RE = re.compile(
    r"sysdiagnose_(\d{4}\.\d{2}\.\d{2}_\d{2}-\d{2}-\d{2}[+\-]\d{4})_(.+?)_(.+?)_([0-9]{2}[A-Z][0-9]{1,5}[a-z]?)$")
_OSVER_RE = re.compile(r'(?:iPhone OS|iOS|iPadOS)\s+(\d{1,2}\.\d{1,2}(?:\.\d{1,2})?)\s+\((\w+)\)')
_MODEL_RE = re.compile(r'"(?:modelCode|product)"\s*:\s*"((?:iPhone|iPad|iPod)\d+,\d+)"')


def analyze_device(ctx: Context) -> list[Finding]:
    ctx.progress("Визначення пристрою та версії iOS…", 0.02)
    dev = ctx.device
    for part in reversed(ctx.root.replace("\\", "/").split("/")):
        m = _DIRNAME_RE.search(part)
        if m:
            dev.sysdiagnose_date = m.group(1)
            dev.model = m.group(3).replace("-", " ")
            dev.build = m.group(4)
            break

    for f in ctx.find(lambda f: f.rel.endswith("SystemVersion.plist")):
        try:
            with open(f.path, "rb") as fh:
                pl = plistlib.load(fh)
            dev.ios_version = dev.ios_version or str(pl.get("ProductVersion", ""))
            dev.build = dev.build or str(pl.get("ProductBuildVersion", ""))
        except Exception:
            pass

    if not dev.ios_version or "," not in dev.model:
        candidates = ctx.find(lambda f: f.rel.endswith((".ips", ".txt", ".log", ".crash")) and f.size < 8 * 1024 * 1024)
        candidates.sort(key=lambda f: (not f.rel.endswith(".ips"), f.size))
        for f in candidates[:400]:
            try:
                with open(f.path, "rb") as fh:
                    head = fh.read(4096).decode("utf-8", errors="replace")
            except OSError:
                continue
            if not dev.ios_version:
                m = _OSVER_RE.search(head)
                if m and (not dev.build or m.group(2) == dev.build):
                    dev.ios_version, dev.build = m.group(1), m.group(2)
            if "," not in dev.model:
                mm = _MODEL_RE.search(head)
                if mm:
                    dev.model = mm.group(1)
            if dev.ios_version and "," in dev.model:
                break
    return check_ios_version(dev)


def check_ios_version(dev: DeviceInfo) -> list[Finding]:
    v = dev.version_tuple()
    if v is None:
        return [Finding("info", "Версія iOS", "Не вдалося визначити версію iOS",
                        f"Збірка: {dev.build or 'невідома'}. Перевірте версію вручну: «Параметри → Загальні → Про пристрій».",
                        remediation=["update_ios"])]
    out: list[Finding] = []
    ver = dev.ios_version
    if (18, 4, 0) <= v < (18, 7, 3):
        out.append(Finding(
            "high", "Версія iOS", f"iOS {ver} вразлива до ланцюжка DarkSword",
            "DarkSword (GTIG/Lookout, березень 2026) атакує iOS 18.4–18.7 через Safari: JavaScriptCore "
            "(CVE-2025-31277, CVE-2025-43529) → ANGLE/WebGL, втеча в GPU-процес (CVE-2025-14174) → "
            "ядро (CVE-2025-43510, CVE-2025-43520) → обхід PAC у dyld (CVE-2026-20700). "
            "Виправлено в iOS 18.7.3 / 26.3. Вразлива версія сама по собі не означає зараження, "
            "але робить його можливим після відкриття одного шкідливого посилання.",
            campaign="DarkSword", remediation=["update_ios", "lockdown_mode", "reboot", "safari_hygiene"]))
    elif (26, 0, 0) <= v < (26, 3, 0):
        out.append(Finding(
            "medium", "Версія iOS", f"iOS {ver}: частина вразливостей DarkSword не закрита",
            "Набір DarkSword офіційно націлений на iOS 18.4–18.7, але в iOS 26.0–26.2 лишається "
            "невиправленою CVE-2026-20700 (обхід PAC у dyld), а в 26.0 — ще й вразливості ядра. "
            "Усі 6 вразливостей ланцюжка закриті в iOS 26.3.",
            campaign="DarkSword", remediation=["update_ios", "lockdown_mode"]))
    elif (13, 0, 0) <= v <= (17, 2, 1):
        out.append(Finding(
            "high", "Версія iOS", f"iOS {ver} вразлива до набору експлойтів Coruna",
            "Coruna (GTIG, березень 2026): 5 ланцюжків і 23 експлойти для iOS 13.0–17.2.1, використовується для "
            "крадіжки криптовалюти (імплант PLASMAGRID впроваджується в powerd). Гілка також не отримує "
            "виправлень від DarkSword-подібних ланцюжків.",
            campaign="Coruna", remediation=["update_ios", "lockdown_mode", "reboot", "crypto_wallets"]))
    elif v < (18, 4, 0):
        out.append(Finding(
            "medium", "Версія iOS", f"iOS {ver} застаріла",
            "Версія поза цільовими діапазонами DarkSword/Coruna, але містить багато публічно відомих "
            "вразливостей, виправлених у новіших випусках.",
            remediation=["update_ios", "lockdown_mode"]))
    else:
        out.append(Finding(
            "info", "Версія iOS", f"iOS {ver} ({dev.build}) — поза відомими вразливими діапазонами",
            "Версія не входить у діапазони DarkSword (18.4–18.7.2) та Coruna (13.0–17.2.1). "
            "Проте встановлюйте оновлення одразу після виходу.",
            remediation=["update_ios"]))
    return out


def parse_ps(path: str) -> list[dict]:
    lines = list(_iter_text_lines(path))
    header_idx = next((i for i, l in enumerate(lines) if "COMMAND" in l and "PID" in l), None)
    if header_idx is None:
        return []
    cols = lines[header_idx].split()
    ncols = len(cols)
    out = []
    for l in lines[header_idx + 1:]:
        if not l.strip():
            continue
        parts = l.split(None, ncols - 1)
        if len(parts) < ncols:
            continue
        row = dict(zip(cols, parts))
        out.append(row)
    return out


def _process_ioc_finding(ind: Indicator, name: str, where: str, evidence: str, src: str) -> Finding:
    return Finding(
        ind.severity, "IOC: процес", f"Процес «{name}» збігається з індикатором {ind.campaign}",
        f"{ind.note}. Виявлено в: {where}. Джерело індикатора: {ind.source}.",
        evidence=evidence, source_file=src, campaign=ind.campaign,
        remediation=["preserve_evidence", "wipe_device", "rotate_credentials", "update_ios", "lockdown_mode",
                     "check_unified_logs"] + (["jailbreak"] if "Jailbreak" in ind.campaign else []))


def analyze_processes(ctx: Context) -> list[Finding]:
    ctx.progress("Аналіз списку процесів (ps.txt)…", 0.08)
    out: list[Finding] = []
    pmap = ctx.iocs.process_map()
    files = ctx.find(lambda f: f.rel.rsplit("/", 1)[-1] == "ps.txt")
    if not files:
        ctx.limitations.append("ps.txt не знайдено — список процесів не перевірено.")
        return out
    total = 0
    for f in files:
        rows = parse_ps(f.path)
        total += len(rows)
        for r in rows:
            cmd = r.get("COMMAND", "")
            name = proc_basename(cmd)
            ev = f"PID {r.get('PID', '?')} PPID {r.get('PPID', '?')} USER {r.get('USER', '?')}: {cmd}"
            ind = pmap.get(name)
            if ind:
                out.append(_process_ioc_finding(ind, name, "списку запущених процесів", ev, f.rel))
                continue
            cls = classify_exec_path(cmd.split(" -")[0])
            if cls:
                out.append(Finding(
                    cls, "Процеси", f"Процес запущено з нестандартного каталогу: {name}",
                    "На стоковій iOS виконувані файли лежать у /System, /usr, /Applications або "
                    "в контейнерах застосунків App Store. Запуск із тимчасових/службових каталогів "
                    "(/private/var/tmp, /private/var/db, /var/mobile/Library…) характерний для шпигунських "
                    "імплантів (Pegasus, Predator) і джейлбрейків.",
                    evidence=ev, source_file=f.rel,
                    remediation=["preserve_evidence", "check_unified_logs", "wipe_device", "jailbreak"]))
            if name == "BackupAgent":
                out.append(Finding(
                    "medium", "Процеси", "Активний застарілий процес BackupAgent",
                    "У сучасних iOS використовується BackupAgent2; активність старого BackupAgent "
                    "була індикатором Operation Triangulation.",
                    evidence=ev, source_file=f.rel, campaign="Operation Triangulation",
                    remediation=["preserve_evidence", "check_unified_logs"]))
    ctx.stats["processes"] = total
    return out


_SD_CLIENT_RE = re.compile(r"remaining client pid:\s*(\d+)\s*\((.*)\)")
_SD_SIGTERM_RE = re.compile(r"SIGTERM:\s*\[(\d+)\]")


def analyze_shutdown_log(ctx: Context) -> list[Finding]:
    ctx.progress("Аналіз shutdown.log…", 0.12)
    out: list[Finding] = []
    pmap = ctx.iocs.process_map()
    files = ctx.find(lambda f: f.rel.endswith("shutdown.log"))
    if not files:
        ctx.limitations.append("shutdown.log не знайдено — історію процесів під час перезавантажень не перевірено.")
        return out
    seen: set[tuple] = set()
    reboots: list[int] = []
    for f in files:
        pending: list[tuple[str, str]] = []
        for line in _iter_text_lines(f.path):
            m = _SD_CLIENT_RE.search(line)
            if m:
                pending.append((m.group(1), m.group(2)))
                continue
            t = _SD_SIGTERM_RE.search(line)
            if t:
                ts = int(t.group(1))
                reboots.append(ts)
                when = _fmt_ts(ts)
                for pid, path in pending:
                    name = proc_basename(path)
                    key = (path,)
                    ind = pmap.get(name)
                    if ind and key not in seen:
                        seen.add(key)
                        out.append(_process_ioc_finding(ind, name, f"shutdown.log (перезавантаження {when})",
                                                        f"pid {pid}: {path}", f.rel))
                        continue
                    cls = classify_exec_path(path)
                    if cls and key not in seen:
                        seen.add(key)
                        out.append(Finding(
                            cls, "shutdown.log", f"Нестандартний процес затримував перезавантаження: {name}",
                            "shutdown.log фіксує процеси, які не завершилися вчасно під час вимкнення. "
                            "Саме так Kaspersky та Amnesty знаходили імпланти Pegasus/Triangulation: "
                            "процеси з /private/var/db/, /private/var/tmp/ та інших нестандартних "
                            f"каталогів. Час перезавантаження: {when}.",
                            evidence=f"pid {pid}: {path}", source_file=f.rel,
                            remediation=["preserve_evidence", "check_unified_logs", "wipe_device"]))
                pending = []
    if reboots:
        reboots.sort()
        ctx.stats["reboots_logged"] = len(reboots)
        ctx.stats["first_reboot"] = _fmt_ts(reboots[0])
        ctx.stats["last_reboot"] = _fmt_ts(reboots[-1])
        ref = _dt.datetime.now().timestamp()
        try:
            ref = _dt.datetime.strptime(ctx.device.sysdiagnose_date[:19], "%Y.%m.%d_%H-%M-%S").timestamp()
        except ValueError:
            pass
        days = (ref - reboots[-1]) / 86400
        if days > 14:
            out.append(Finding("low", "Гігієна", f"Пристрій давно не перезавантажувався (останній запис: {_fmt_ts(reboots[-1])})",
                               "Імпланти, що працюють лише в пам'яті (DarkSword, GHOST*), зникають після перезавантаження. "
                               "Перезавантажуйте пристрій регулярно.", source_file=files[0].rel,
                               remediation=["reboot"]))
    return out


def _fmt_ts(ts: float) -> str:
    try:
        return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return str(ts)


DARKSWORD_INJECT_TARGETS = {"mediaplaybackd", "configd", "wifid", "securityd", "UserEventAgent"}
WEBKIT_PROCS = {"com.apple.WebKit.WebContent": "WebContent", "com.apple.WebKit.GPU": "GPU",
                "com.apple.WebKit.Networking": "Networking", "MobileSafari": "Safari"}
IMESSAGE_PROCS = {"MessagesBlastDoorService", "BlastDoor", "IMTranscoderAgent", "imagent",
                  "com.apple.MobileSMS.MessagesBlastDoorService", "IMDPersistenceAgent"}


@dataclass
class CrashInfo:
    rel: str
    proc: str
    proc_path: str
    bug_type: str
    when: Optional[_dt.datetime]
    images: list[str]
    names: set[str]


_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")


def _parse_when(s: str) -> Optional[_dt.datetime]:
    m = _TS_RE.search(s or "")
    if not m:
        return None
    try:
        return _dt.datetime.strptime(m.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _walk_json(o, names: set[str], images: list[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str):
                if k in ("name", "procname", "procName", "app_name", "process", "parentProc", "responsibleProc"):
                    names.add(v)
                if k in ("path", "procPath") and v.startswith("/"):
                    images.append(v)
            else:
                _walk_json(v, names, images, depth + 1)
    elif isinstance(o, list):
        for v in o[:5000]:
            _walk_json(v, names, images, depth + 1)


def parse_crash(f: FileEntry) -> Optional[CrashInfo]:
    try:
        with open(f.path, "rb") as fh:
            raw = fh.read(32 * 1024 * 1024).decode("utf-8", errors="replace")
    except OSError:
        return None
    names: set[str] = set()
    images: list[str] = []
    header: dict = {}
    body: dict = {}
    first, _, rest = raw.partition("\n")
    try:
        header = json.loads(first)
        if rest.strip():
            try:
                body = json.loads(rest)
            except json.JSONDecodeError:
                body = {}
    except json.JSONDecodeError:
        header = {}
    if header or body:
        _walk_json(body, names, images)
        proc = body.get("procName") or header.get("app_name") or header.get("name") or ""
        proc_path = body.get("procPath", "")
        bug_type = str(header.get("bug_type", ""))
        when = _parse_when(header.get("timestamp", "") or body.get("captureTime", ""))
        if not body:
            images += re.findall(r"(/(?:System|usr|private|var|Applications|Developer|tmp)[^\s\"'<>]*)", rest)
        if proc:
            names.add(proc)
    else:
        m = re.search(r"^Process:\s+(\S+)\s*\[", raw, re.M)
        proc = m.group(1) if m else ""
        pm = re.search(r"^Path:\s+(.+)$", raw, re.M)
        proc_path = pm.group(1).strip() if pm else ""
        dm = re.search(r"^Date/Time:\s+(.+)$", raw, re.M)
        when = _parse_when(dm.group(1)) if dm else None
        bug_type = "panic" if "panic" in f.rel.lower() else "text"
        bi = raw.find("Binary Images:")
        if bi >= 0:
            images = re.findall(r"(/[^\s<>]+)", raw[bi:])
        if proc:
            names.add(proc)
    if "panic" in f.rel.lower():
        bug_type = bug_type or "210"
    return CrashInfo(f.rel, proc, proc_path, bug_type, when, images, names)


def analyze_crashes(ctx: Context) -> list[Finding]:
    ctx.progress("Аналіз звітів про збої…", 0.16)
    out: list[Finding] = []
    pmap = ctx.iocs.process_map()
    files = ctx.find(lambda f: f.rel.lower().endswith((".ips", ".crash", ".panic"))
                     or "panic-full" in f.rel.lower())
    ctx.stats["crash_reports"] = len(files)
    if not files:
        out.append(Finding(
            "info", "Збої", "У sysdiagnose немає жодного звіту про збої",
            "Таке буває на «чистих» пристроях, але GHOSTBLADE видаляє весь каталог DiagnosticReports, "
            "а GHOSTKNIFE — звіти mediaplaybackd, SpringBoard, com.apple.WebKit.* і panic-full. "
            "Якщо пристроєм активно користуються давно, повна відсутність звітів підозріла.",
            remediation=["monitor_crashes", "check_unified_logs"]))
        return out

    crashes: list[CrashInfo] = []
    for i, f in enumerate(files):
        if i % 25 == 0:
            _check_cancel(ctx)
            ctx.progress(f"Звіти про збої: {i}/{len(files)}", 0.16 + 0.10 * i / max(1, len(files)))
        c = parse_crash(f)
        if c:
            crashes.append(c)

    groups: dict[str, list[CrashInfo]] = defaultdict(list)
    reported_ioc: set[tuple] = set()
    for c in crashes:
        for n in c.names:
            base = n.rsplit("/", 1)[-1]
            ind = pmap.get(base)
            if ind and (base, c.rel) not in reported_ioc:
                reported_ioc.add((base, c.rel))
                out.append(_process_ioc_finding(ind, base, f"звіті про збій/діагностиці ({c.rel})",
                                                f"{c.rel}: згадується процес {n}", c.rel))
        proc = c.proc
        is_daemon = norm_path(c.proc_path).startswith(("/System/", "/usr/", "/sbin/")) if c.proc_path else \
            proc in DARKSWORD_INJECT_TARGETS or proc == "powerd"
        has_jsc = any("JavaScriptCore" in p for p in c.images)
        when = c.when.strftime("%Y-%m-%d %H:%M:%S") if c.when else "час невідомий"

        if proc in DARKSWORD_INJECT_TARGETS and has_jsc:
            out.append(Finding(
                "high", "Збої: DarkSword", f"JavaScriptCore завантажено в системний демон {proc}",
                f"У звіті про збій {proc} ({when}) серед завантажених образів є JavaScriptCore. "
                "Цей демон не використовує JavaScript; за даними GTIG/Lookout, DarkSword впроваджує копію "
                "JavaScriptCore в mediaplaybackd, а потім у configd, wifid, securityd та UserEventAgent, "
                "щоб виконувати там свої JS-імпланти (GHOSTBLADE/GHOSTKNIFE/GHOSTSABER). "
                "Це сильна ознака експлуатації.",
                evidence="\n".join(p for p in c.images if "JavaScriptCore" in p)[:800], source_file=c.rel,
                campaign="DarkSword",
                remediation=["preserve_evidence", "reboot", "update_ios", "lockdown_mode", "wipe_device",
                             "rotate_credentials", "crypto_wallets", "check_unified_logs"]))
        if is_daemon:
            foreign = sorted({p for p in c.images
                              if p.startswith("/") and not norm_path(p).startswith(DAEMON_IMAGE_PREFIXES)})
            if foreign:
                out.append(Finding(
                    "high", "Збої: ін'єкція", f"Системний процес {proc} завантажив бібліотеку з нестандартного шляху",
                    f"У звіті про збій {proc} ({when}) є образи поза /System і /usr. "
                    "Системні демони iOS завантажують лише підписані Apple бібліотеки із системного розділу; "
                    "сторонній образ вказує на ін'єкцію коду (імплант, твік джейлбрейку, Frida). "
                    + ("Coruna/PLASMAGRID впроваджується саме в powerd." if proc == "powerd" else ""),
                    evidence="\n".join(foreign[:15]), source_file=c.rel,
                    campaign="Coruna" if proc == "powerd" else "",
                    remediation=["preserve_evidence", "wipe_device", "rotate_credentials", "jailbreak",
                                 "check_unified_logs"]))

        key = None
        if proc in WEBKIT_PROCS:
            key = WEBKIT_PROCS[proc]
        elif proc == "mediaplaybackd":
            key = "mediaplaybackd"
        elif proc in IMESSAGE_PROCS or "BlastDoor" in proc:
            key = "iMessage"
        elif proc == "SpringBoard":
            key = "SpringBoard"
        elif proc == "powerd":
            key = "powerd"
        elif proc in DARKSWORD_INJECT_TARGETS:
            key = "inject_target"
        elif c.bug_type == "210" or "panic" in c.rel.lower():
            key = "panic"
        if key:
            groups[key].append(c)

    def lst(cs: list[CrashInfo]) -> str:
        return "\n".join(f"{(c.when.strftime('%Y-%m-%d %H:%M:%S') if c.when else '?')}  {c.proc or '-'}  {c.rel}"
                         for c in sorted(cs, key=lambda x: x.when or _dt.datetime.min))[:3000]

    wk = groups.get("WebContent", []) + groups.get("GPU", []) + groups.get("Networking", []) + groups.get("Safari", [])
    if wk:
        sev = "medium" if len(wk) >= 3 or groups.get("GPU") else "low"
        out.append(Finding(
            sev, "Збої: WebKit", f"Збої процесів WebKit/Safari: {len(wk)}",
            "DarkSword починає атаку в процесі WebContent (JavaScriptCore), потім через WebGL/ANGLE "
            "переходить у GPU-процес. Невдалі спроби експлуатації часто залишають збої WebContent і "
            "особливо com.apple.WebKit.GPU. Поодинокі збої WebContent зазвичай нешкідливі.",
            evidence=lst(wk), source_file=wk[0].rel, campaign="DarkSword" if sev == "medium" else "",
            remediation=["monitor_crashes", "safari_hygiene", "reboot", "update_ios"]))
    mpd = groups.get("mediaplaybackd", [])
    if mpd:
        out.append(Finding(
            "medium", "Збої: DarkSword", f"Збої mediaplaybackd: {len(mpd)}",
            "mediaplaybackd — ключова точка ланцюжка DarkSword: експлойт ядра впроваджує в нього JavaScriptCore "
            "і запускає pe_main.js. GHOSTKNIFE спеціально видаляє звіти з «mediaplaybackd» у назві.",
            evidence=lst(mpd), source_file=mpd[0].rel, campaign="DarkSword",
            remediation=["monitor_crashes", "reboot", "update_ios", "lockdown_mode"]))
    gpu = groups.get("GPU", []) + groups.get("WebContent", [])
    if gpu and mpd:
        pairs = [(a, b) for a in gpu for b in mpd if a.when and b.when and abs((a.when - b.when).total_seconds()) <= 1800]
        if pairs:
            a, b = pairs[0]
            out.append(Finding(
                "high", "Збої: DarkSword", "Збій WebKit і mediaplaybackd у межах 30 хвилин",
                "Послідовність «збій процесу WebKit → збій mediaplaybackd» відповідає етапам ланцюжка "
                "DarkSword (WebContent → GPU → mediaplaybackd). Збігів за часом: "
                f"{len(pairs)}.",
                evidence=f"{a.when}  {a.proc}  {a.rel}\n{b.when}  {b.proc}  {b.rel}", source_file=a.rel,
                campaign="DarkSword",
                remediation=["preserve_evidence", "reboot", "update_ios", "lockdown_mode", "wipe_device",
                             "rotate_credentials", "check_unified_logs"]))
    im = groups.get("iMessage", [])
    if im:
        out.append(Finding(
            "medium", "Збої: iMessage", f"Збої компонентів iMessage/BlastDoor: {len(im)}",
            "Збої BlastDoor, IMTranscoderAgent та imagent супроводжували zero-click атаки через iMessage "
            "(FORCEDENTRY, BLASTPASS — Pegasus). Окремий збій може бути випадковим.",
            evidence=lst(im), source_file=im[0].rel, campaign="Pegasus (zero-click)",
            remediation=["monitor_crashes", "lockdown_mode", "update_ios", "reboot"]))
    sb = groups.get("SpringBoard", [])
    if sb:
        out.append(Finding(
            "low", "Збої", f"Збої SpringBoard: {len(sb)}",
            "Фінальний ексфільтраційний модуль DarkSword впроваджується в SpringBoard, а GHOSTKNIFE видаляє "
            "звіти SpringBoard. Збій SpringBoard («респрінг») часто трапляється і без атаки.",
            evidence=lst(sb), source_file=sb[0].rel, remediation=["monitor_crashes"]))
    pw = groups.get("powerd", [])
    if pw:
        out.append(Finding(
            "medium", "Збої: Coruna", f"Збої powerd: {len(pw)}",
            "Coruna/PLASMAGRID впроваджується в демон powerd (працює від root). Збої powerd трапляються рідко.",
            evidence=lst(pw), source_file=pw[0].rel, campaign="Coruna",
            remediation=["monitor_crashes", "reboot", "update_ios"]))
    it = groups.get("inject_target", [])
    if it:
        out.append(Finding(
            "low", "Збої", f"Збої демонів configd/wifid/securityd/UserEventAgent: {len(it)}",
            "У ці демони DarkSword впроваджує JavaScriptCore після підвищення привілеїв. Без слідів "
            "JavaScriptCore в образах збій сам по собі малоінформативний.",
            evidence=lst(it), source_file=it[0].rel, remediation=["monitor_crashes"]))
    pn = groups.get("panic", [])
    if pn:
        out.append(Finding(
            "medium" if len(pn) >= 3 else "low", "Збої: ядро", f"Паніки ядра: {len(pn)}",
            "Експлойти ядра (у DarkSword — CVE-2025-43510/43520) у разі невдачі викликають kernel panic. "
            "GHOSTKNIFE видаляє файли panic-full. Часті паніки без апаратної причини — привід для перевірки.",
            evidence=lst(pn), source_file=pn[0].rel, remediation=["monitor_crashes", "update_ios"]))
    return out


CHUNK = 16 * 1024 * 1024
OVERLAP = 512
_DENY_CTX = re.compile(rb"deny|denied|Sandbox|sandbox|jailbreak|stat\(|access\(|canOpenURL", re.I)


class _Hits:
    def __init__(self) -> None:
        self.data: dict[int, dict] = {}

    def add(self, ind: Indicator, src: str, ctx_bytes: bytes, matched: str, downgrade: bool) -> None:
        key = id(ind)
        h = self.data.get(key)
        if h is None:
            h = self.data[key] = {"ind": ind, "src": src, "srcs": [], "count": 0, "samples": [], "matched": set(),
                                  "all_downgrade": True}
        if src not in h["srcs"]:
            h["srcs"].append(src)
        h["count"] += 1
        h["matched"].add(matched)
        h["all_downgrade"] = h["all_downgrade"] and downgrade
        if len(h["samples"]) < 5:
            h["samples"].append(_printable(ctx_bytes))


def _scan_bytes(rx: re.Pattern, db: IOCDatabase, data: bytes, src: str, hits: _Hits) -> None:
    for m in rx.finditer(data):
        ind = db.indicator_for_match(m)
        if not ind:
            continue
        s, e = m.start(), m.end()
        ctx_b = data[max(0, s - 100): e + 100]
        downgrade = ind.type == "file_path" and bool(_DENY_CTX.search(ctx_b))
        hits.add(ind, src, ctx_b, m.group(0).decode("utf-8", "replace"), downgrade)


def _scan_file(rx: re.Pattern, db: IOCDatabase, path: str, src: str, hits: _Hits) -> None:
    with open(path, "rb") as fh:
        prev = b""
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            data = prev + chunk
            _scan_bytes(rx, db, data, src, hits)
            prev = data[-OVERLAP:]


IOC_TYPE_LABEL = {"domain": "домен", "url": "URL", "ip": "IP-адреса", "file_path": "шлях до файлу",
                  "string": "рядок", "regex": "шаблон", "bundle_id": "bundle id"}


def _hits_to_findings(hits: _Hits, where: str) -> list[Finding]:
    out = []
    for h in hits.data.values():
        ind: Indicator = h["ind"]
        sev = ind.severity
        note = ind.note
        if h["all_downgrade"]:
            sev = "low"
            note += ". Контекст схожий на перевірку існування шляху (sandbox deny / перевірка джейлбрейку "
            "застосунком) — найімовірніше, це не сам артефакт, а чужа перевірка."
        typename = IOC_TYPE_LABEL.get(ind.type, ind.type)
        rem = ["preserve_evidence", "update_ios", "lockdown_mode", "check_unified_logs"]
        if sev in ("critical", "high"):
            rem += ["wipe_device", "rotate_credentials", "reboot"]
            if any(k in ind.campaign for k in ("DarkSword", "Coruna")):
                rem.append("crypto_wallets")
        if ind.type in ("domain", "url", "ip"):
            rem.append("safari_hygiene")
        if "Jailbreak" in ind.campaign:
            rem = ["jailbreak", "preserve_evidence", "wipe_device"]
        shown = ind.value if ind.type != "regex" else sorted(h["matched"])[0]
        if len(shown) > 80:
            shown = shown[:77] + "…"
        files = h["srcs"]
        out.append(Finding(
            sev, f"IOC: {typename}", f"{ind.set_name}: {typename} «{shown}» ({h['count']}× у {len(files)} файл.)",
            f"{note}. Кампанія: {ind.campaign}; джерело індикатора: {ind.source}. Знайдено в {where}.",
            evidence="Файли:\n  " + "\n  ".join(files[:20]) + "\n\nЗбіги: "
                     + ", ".join(sorted(h["matched"]))[:300] + "\n\nКонтекст:\n" + "\n---\n".join(h["samples"]),
            source_file=h["src"], campaign=ind.campaign, remediation=rem))
    return out


def analyze_ioc_scan(ctx: Context) -> list[Finding]:
    rx = ctx.iocs.byte_regex()
    if rx is None:
        return []
    hits = _Hits()
    files = [f for f in ctx.files if f.size > 0]
    total = sum(f.size for f in files) or 1
    done = 0
    for f in files:
        _check_cancel(ctx)
        ctx.progress(f"Пошук IOC: {f.rel}", 0.28 + 0.32 * done / total)
        try:
            _scan_file(rx, ctx.iocs, f.path, f.rel, hits)
        except OSError:
            pass
        done += f.size
    names_blob = "\n".join(f.rel for f in ctx.files).encode("utf-8", "replace")
    _scan_bytes(rx, ctx.iocs, names_blob, "<імена файлів в архіві>", hits)
    ctx.stats["bytes_scanned"] = done
    return _hits_to_findings(hits, "файлах sysdiagnose")


def analyze_extra_logs(ctx: Context) -> list[Finding]:
    rx = ctx.iocs.byte_regex()
    if rx is None or not ctx.extra_logs:
        return []
    hits = _Hits()
    for p in ctx.extra_logs:
        _check_cancel(ctx)
        ctx.progress(f"Дод. журнал: {os.path.basename(p)}", 0.62)
        try:
            _scan_file(rx, ctx.iocs, p, os.path.basename(p), hits)
        except OSError as e:
            ctx.limitations.append(f"Не вдалося прочитати {p}: {e}")
    return _hits_to_findings(hits, "додаткових журналах")


def analyze_unified_logs(ctx: Context) -> list[Finding]:
    tv = [f for f in ctx.files if f.rel.endswith(".tracev3")]
    ctx.stats["tracev3_files"] = len(tv)
    if not tv:
        ctx.limitations.append("Unified logs (*.tracev3) в архіві не знайдено.")
        return []
    if not ctx.deep_logs:
        ctx.limitations.append(
            f"Unified logs ({len(tv)} файлів .tracev3) стиснуті LZ4 і перевірені лише поверхово. "
            "Увімкніть «Глибокий аналіз unified logs» або завантажте вивід `log show` як дод. файл.")
        return []
    rx = ctx.iocs.byte_regex()
    if rx is None:
        return []
    hits = _Hits()
    total = sum(f.size for f in tv) or 1
    done = 0
    blobs = 0
    for f in tv:
        _check_cancel(ctx)
        ctx.progress(f"Unified logs: {f.rel}", 0.62 + 0.25 * done / total)
        try:
            for blob in tracev3.iter_decompressed(f.path):
                _check_cancel(ctx)
                blobs += 1
                _scan_bytes(rx, ctx.iocs, blob, f.rel, hits)
        except (OSError, ValueError):
            pass
        done += f.size
    ctx.stats["tracev3_chunks"] = blobs
    ctx.limitations.append("Unified logs розпаковано й перевірено за рядками; значень, які iOS позначає як <private>, "
                           "у логах немає, тож їх перевірити неможливо.")
    return _hits_to_findings(hits, "unified logs (tracev3)")


_PROC_COL_RE = re.compile(r"process|procname|proc_name|execname|bundleid|bundle_id|appname|app_name|launchpath|exec", re.I)
_PATH_COL_RE = re.compile(r"processpath|procpath|executable|launchpath|execpath|exec_path", re.I)


def analyze_sqlite(ctx: Context) -> list[Finding]:
    ctx.progress("Аналіз баз SQLite (powerlog тощо)…", 0.88)
    out: list[Finding] = []
    pmap = ctx.iocs.process_map()
    bundle_iocs = {i.value: i for i in ctx.iocs.of_type("bundle_id")}
    dbs = []
    for f in ctx.files:
        if f.size < 512:
            continue
        try:
            with open(f.path, "rb") as fh:
                if fh.read(16) == b"SQLite format 3\x00":
                    dbs.append(f)
        except OSError:
            continue
    ctx.stats["sqlite_dbs"] = len(dbs)
    seen: set = set()
    for f in dbs:
        _check_cancel(ctx)
        try:
            uri = "file:" + f.path.replace("\\", "/") + "?mode=ro&immutable=1"
            con = sqlite3.connect(uri, uri=True)
            con.text_factory = lambda b: b.decode("utf-8", "replace")
        except sqlite3.Error:
            continue
        try:
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for t in tables:
                try:
                    cols = [r[1] for r in con.execute(f'PRAGMA table_info("{t}")')]
                except sqlite3.Error:
                    continue
                pcols = [c for c in cols if _PROC_COL_RE.search(c)]
                if not pcols:
                    continue
                sel = ", ".join(f'"{c}"' for c in pcols)
                try:
                    rows = con.execute(f'SELECT DISTINCT {sel} FROM "{t}" LIMIT 200000')
                except sqlite3.Error:
                    continue
                for row in rows:
                    for c, v in zip(pcols, row):
                        if not isinstance(v, str) or not v:
                            continue
                        base = v.rsplit("/", 1)[-1]
                        ind = pmap.get(base) or bundle_iocs.get(v)
                        if ind and (ind.value, f.rel) not in seen:
                            seen.add((ind.value, f.rel))
                            out.append(_process_ioc_finding(ind, base, f"базі {f.rel}, таблиця {t}.{c}",
                                                            f"{t}.{c} = {v}", f.rel))
                        elif _PATH_COL_RE.search(c) and v.startswith("/"):
                            cls = classify_exec_path(v)
                            if cls and (v, f.rel) not in seen:
                                seen.add((v, f.rel))
                                out.append(Finding(
                                    cls, "Powerlog/SQLite", f"Виконуваний файл із нестандартного каталогу: {base}",
                                    f"У базі {f.rel} (таблиця {t}) зафіксовано процес, запущений поза системними "
                                    "каталогами. Powerlog зберігає історію процесів за кілька днів, тому тут "
                                    "можуть лишитися сліди вже завершених імплантів.",
                                    evidence=f"{t}.{c} = {v}", source_file=f.rel,
                                    remediation=["preserve_evidence", "check_unified_logs", "wipe_device"]))
        finally:
            con.close()
    return out


def analyze_hashes(ctx: Context) -> list[Finding]:
    hmap = ctx.iocs.sha256_map()
    if not hmap:
        return []
    out = []
    for f in ctx.files:
        if f.size == 0 or f.size > 100 * 1024 * 1024:
            continue
        _check_cancel(ctx)
        h = hashlib.sha256()
        try:
            with open(f.path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
        except OSError:
            continue
        ind = hmap.get(h.hexdigest())
        if ind:
            out.append(Finding("critical", "IOC: хеш", f"{ind.campaign}: файл збігається з відомим зразком",
                               f"{ind.note}. SHA-256 {ind.value}.", evidence=f.rel, source_file=f.rel,
                               campaign=ind.campaign,
                               remediation=["preserve_evidence", "wipe_device", "rotate_credentials", "crypto_wallets"]))
    return out


def _load_plist(path: str):
    try:
        with open(path, "rb") as fh:
            return plistlib.load(fh)
    except Exception:
        return None


def _collect_payloads(o, acc: list[dict], depth: int = 0) -> None:
    if depth > 10:
        return
    if isinstance(o, dict):
        if "PayloadType" in o and ("PayloadIdentifier" in o or "PayloadDisplayName" in o):
            acc.append({k: str(o.get(k, "")) for k in ("PayloadType", "PayloadIdentifier", "PayloadDisplayName",
                                                        "PayloadOrganization")})
        for v in o.values():
            _collect_payloads(v, acc, depth + 1)
    elif isinstance(o, list):
        for v in o:
            _collect_payloads(v, acc, depth + 1)


def analyze_profiles(ctx: Context) -> list[Finding]:
    ctx.progress("Профілі конфігурації та налаштування…", 0.94)
    out: list[Finding] = []
    payloads: list[dict] = []
    lockdown: Optional[bool] = None
    for f in ctx.files:
        if not f.rel.endswith(".plist") or f.size > 8 * 1024 * 1024:
            continue
        low = f.rel.lower()
        interesting_profile = any(k in low for k in ("managedconfiguration", "mcstate", "profile", "mdm"))
        try:
            with open(f.path, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        has_ldm = b"LDMGlobalEnabled" in raw
        if not interesting_profile and not has_ldm:
            continue
        pl = _load_plist(f.path)
        if pl is None:
            continue
        if has_ldm and isinstance(pl, dict) and "LDMGlobalEnabled" in pl:
            lockdown = bool(pl.get("LDMGlobalEnabled"))
        if interesting_profile:
            _collect_payloads(pl, payloads)
    uniq = {(p["PayloadType"], p["PayloadIdentifier"]): p for p in payloads}
    if uniq:
        mdm = [p for p in uniq.values() if p["PayloadType"] in ("com.apple.mdm", "com.apple.security.scep")]
        vpn_proxy = [p for p in uniq.values() if any(k in p["PayloadType"] for k in ("vpn", "proxy", "dnsSettings", "webcontent-filter"))]
        certs = [p for p in uniq.values() if p["PayloadType"] in ("com.apple.security.root", "com.apple.security.pem", "com.apple.security.pkcs1")]
        ev = "\n".join(f"{p['PayloadType']}  {p['PayloadIdentifier']}  «{p['PayloadDisplayName']}»  {p['PayloadOrganization']}"
                       for p in uniq.values())[:3000]
        sev = "medium" if (vpn_proxy or certs) else ("low" if mdm else "info")
        out.append(Finding(
            sev, "Профілі", f"Знайдено профілі конфігурації: {len(uniq)}",
            "Профілі можуть встановлювати кореневі сертифікати, проксі, VPN, DNS і MDM — це дає змогу "
            "перехоплювати трафік. Переконайтеся, що кожен профіль встановили ви або ваша організація."
            + (" Виявлено VPN/проксі/DNS/фільтр." if vpn_proxy else "")
            + (" Виявлено кореневі сертифікати." if certs else "")
            + (" Пристрій перебуває під керуванням MDM." if mdm else ""),
            evidence=ev, remediation=["remove_profiles"]))
    if lockdown is True:
        ctx.stats["lockdown_mode"] = "увімкнено"
    elif lockdown is False:
        ctx.stats["lockdown_mode"] = "вимкнено"
        out.append(Finding("low", "Гігієна", "Режим блокування (Lockdown Mode) вимкнено",
                           "Режим блокування вимикає JIT, WebGL/WebGPU та інші вектори, які використовує "
                           "DarkSword; Coruna припиняє роботу, якщо режим увімкнено.",
                           remediation=["lockdown_mode"]))
    else:
        ctx.stats["lockdown_mode"] = "не визначено"
    return out


ALL_ANALYZERS = [
    ("Пристрій", analyze_device),
    ("Процеси", analyze_processes),
    ("shutdown.log", analyze_shutdown_log),
    ("Збої", analyze_crashes),
    ("IOC-скан", analyze_ioc_scan),
    ("Дод. журнали", analyze_extra_logs),
    ("Unified logs", analyze_unified_logs),
    ("SQLite", analyze_sqlite),
    ("Хеші", analyze_hashes),
    ("Профілі", analyze_profiles),
]
