from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import zipfile
from typing import Callable, Optional

ProgressCb = Optional[Callable[[str], None]]


class SysdiagnoseSource:

    def __init__(self, path: str, progress: ProgressCb = None) -> None:
        self.input_path = os.path.abspath(path)
        self.progress = progress or (lambda s: None)
        self._tmp: Optional[str] = None
        self.root: str = ""

    def __enter__(self) -> "SysdiagnoseSource":
        if os.path.isdir(self.input_path):
            self.root = self._find_root(self.input_path)
        else:
            self._tmp = tempfile.mkdtemp(prefix="sysdiag_")
            self._extract(self.input_path, self._tmp)
            self.root = self._find_root(self._tmp)
        return self

    def __exit__(self, *exc) -> None:
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)

    def _extract(self, path: str, dest: str) -> None:
        dest_abs = os.path.realpath(dest)
        lower = path.lower()
        if lower.endswith(".zip"):
            with zipfile.ZipFile(path) as zf:
                members = zf.infolist()
                for i, m in enumerate(members):
                    target = os.path.realpath(os.path.join(dest, m.filename))
                    if not target.startswith(dest_abs + os.sep) and target != dest_abs:
                        continue
                    if i % 200 == 0:
                        self.progress(f"Розпакування {i}/{len(members)}")
                    zf.extract(m, dest)
            return
        if not tarfile.is_tarfile(path):
            raise ValueError("Файл не є tar/tar.gz/zip архівом sysdiagnose")
        self.progress("Розпакування архіву…")
        with tarfile.open(path, "r:*") as tf:
            count = 0
            for m in tf:
                if not (m.isfile() or m.isdir()):
                    continue
                name = m.name.replace("\\", "/")
                safe = "/".join(_win_safe(p) for p in name.split("/") if p not in ("", ".", ".."))
                if not safe:
                    continue
                target = os.path.realpath(os.path.join(dest, safe))
                if not target.startswith(dest_abs + os.sep):
                    continue
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    continue
                with src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
                count += 1
                if count % 500 == 0:
                    self.progress(f"Розпаковано файлів: {count}")

    @staticmethod
    def _find_root(base: str) -> str:
        markers = {"ps.txt", "logs", "system_logs.logarchive", "crashes_and_spins", "summaries"}
        for dirpath, dirnames, filenames in os.walk(base):
            names = set(dirnames) | set(filenames)
            if len(markers & names) >= 2:
                return dirpath
            if dirpath[len(base):].count(os.sep) > 3:
                dirnames[:] = []
        return base


_BAD = '<>:"|?*'


def _win_safe(part: str) -> str:
    if os.name != "nt":
        return part
    return "".join("_" if (c in _BAD or ord(c) < 32) else c for c in part).rstrip(" .") or "_"
