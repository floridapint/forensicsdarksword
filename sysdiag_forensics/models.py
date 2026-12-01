from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEVERITY_LABEL = {
    "critical": "КРИТИЧНО",
    "high": "ВИСОКИЙ",
    "medium": "СЕРЕДНІЙ",
    "low": "НИЗЬКИЙ",
    "info": "ІНФО",
}
SEVERITY_COLOR = {
    "critical": "#b00020",
    "high": "#e65100",
    "medium": "#c79100",
    "low": "#1565c0",
    "info": "#607d8b",
}


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    description: str
    evidence: str = ""
    source_file: str = ""
    campaign: str = ""
    remediation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 99)


@dataclass
class DeviceInfo:
    model: str = ""
    ios_version: str = ""
    build: str = ""
    sysdiagnose_date: str = ""
    serial_hint: str = ""

    def version_tuple(self) -> Optional[tuple[int, ...]]:
        if not self.ios_version:
            return None
        try:
            parts = tuple(int(p) for p in self.ios_version.split("."))
        except ValueError:
            return None
        return parts + (0,) * (3 - len(parts))


@dataclass
class ScanResult:
    root: str
    device: DeviceInfo
    findings: list[Finding]
    stats: dict
    limitations: list[str]

    def max_severity(self) -> Optional[str]:
        if not self.findings:
            return None
        return min(self.findings, key=lambda f: f.rank).severity

    def verdict(self) -> tuple[str, str]:
        posture = [f for f in self.findings if f.category in POSTURE_CATEGORIES and f.severity in ("critical", "high", "medium")]
        tail = (" Проте версія iOS вразлива до відомих ланцюжків — оновіться." if posture else "")
        actionable = [f for f in self.findings if f.severity != "info" and f.category not in POSTURE_CATEGORIES]
        if not actionable:
            return ("medium" if posture else "ok",
                    "Явних слідів компрометації не виявлено. Це не гарантує відсутності "
                    "зараження: DarkSword і подібні ланцюжки працюють у пам'яті та видаляють сліди." + tail)
        top = min(actionable, key=lambda f: f.rank).severity
        if top == "critical":
            return ("critical", "ВИЯВЛЕНО ІНДИКАТОРИ КОМПРОМЕТАЦІЇ. Пристрій слід вважати зараженим "
                                "або атакованим — виконайте план реагування нижче.")
        if top == "high":
            return ("high", "Знайдено сильні підозрілі ознаки. Потрібні поглиблена перевірка "
                            "та захисні заходи." + tail)
        if top == "medium":
            return ("medium", "Є підозрілі артефакти, які можуть бути як слідами атаки, "
                              "так і звичайними збоями. Рекомендується перевірити вручну." + tail)
        return ("medium" if posture else "low",
                "Знайдено лише слабкі ознаки / зауваження щодо гігієни безпеки." + tail)


POSTURE_CATEGORIES = {"Версія iOS", "Гігієна"}
