from __future__ import annotations

import traceback
from typing import Callable, Optional

from .analyzers import ALL_ANALYZERS, Cancelled, Context
from .archive import SysdiagnoseSource
from .ioc import IOCDatabase
from .models import Finding, ScanResult
from . import remediation


def run_scan(path: str, iocs: IOCDatabase, *, deep_logs: bool = False, extra_logs: Optional[list[str]] = None,
             progress: Optional[Callable[[str, float], None]] = None,
             is_cancelled: Optional[Callable[[], bool]] = None) -> ScanResult:
    progress = progress or (lambda m, f: None)
    is_cancelled = is_cancelled or (lambda: False)
    with SysdiagnoseSource(path, progress=lambda m: progress(m, 0.01)) as src:
        ctx = Context(root=src.root, iocs=iocs, progress=progress, is_cancelled=is_cancelled,
                      deep_logs=deep_logs, extra_logs=list(extra_logs or []))
        progress("Індексація файлів…", 0.01)
        ctx.index()
        findings: list[Finding] = []
        for name, fn in ALL_ANALYZERS:
            if is_cancelled():
                raise Cancelled()
            try:
                findings.extend(fn(ctx))
            except Cancelled:
                raise
            except Exception as e:
                ctx.limitations.append(f"Помилка аналізатора «{name}»: {e}")
                ctx.stats.setdefault("errors", []).append(traceback.format_exc())
        findings = _dedupe(findings)
        findings.sort(key=lambda f: (f.rank, f.category, f.title))
        ctx.stats["ioc_count"] = len(iocs.indicators)
        ctx.stats["ioc_sources"] = list(iocs.loaded_sources)
        progress("Готово", 1.0)
        return ScanResult(root=path, device=ctx.device, findings=findings, stats=ctx.stats,
                          limitations=ctx.limitations)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.severity, f.title, f.source_file)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def remediation_plan(result: ScanResult) -> list[dict]:
    keys = set(remediation.baseline_keys())
    for f in result.findings:
        keys.update(f.remediation)
    return remediation.build_plan(keys)
