from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Iterable, Optional

BUILTIN_PATH = os.path.join(os.path.dirname(__file__), "iocs", "builtin.json")

VALID_TYPES = {"domain", "url", "ip", "process", "file_path", "string", "regex", "sha256", "bundle_id"}


@dataclass
class Indicator:
    type: str
    value: str
    severity: str
    note: str
    set_name: str
    campaign: str
    source: str


class IOCDatabase:
    def __init__(self) -> None:
        self.indicators: list[Indicator] = []
        self.loaded_sources: list[str] = []
        self._byte_regex: Optional[re.Pattern] = None
        self._group_map: dict[str, Indicator] = {}

    def load_builtin(self) -> None:
        self.load_file(BUILTIN_PATH)

    def load_file(self, path: str) -> int:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        before = len(self.indicators)
        if isinstance(data, dict) and data.get("type") == "bundle":
            self._load_stix2(data, os.path.basename(path))
        elif isinstance(data, dict) and "sets" in data:
            for s in data["sets"]:
                for ind in s.get("indicators", []):
                    self._add(ind.get("type", ""), ind.get("value", ""), ind.get("severity", "critical"),
                              ind.get("note", ""), s.get("name", os.path.basename(path)),
                              s.get("campaign", s.get("name", "")), s.get("source", path))
        else:
            raise ValueError("Невідомий формат IOC-файлу (очікується STIX2 bundle або {\"sets\": [...]})")
        self._byte_regex = None
        added = len(self.indicators) - before
        self.loaded_sources.append(f"{os.path.basename(path)} ({added})")
        return added

    _STIX_RE = re.compile(r"\[\s*([\w\-]+):([\w\.\-']+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]")
    _STIX_TYPE_MAP = {
        ("domain-name", "value"): "domain",
        ("url", "value"): "url",
        ("ipv4-addr", "value"): "ip",
        ("ipv6-addr", "value"): "ip",
        ("process", "name"): "process",
        ("file", "name"): "string",
        ("file", "path"): "file_path",
        ("file", "hashes.sha256"): "sha256",
        ("file", "hashes.'SHA-256'"): "sha256",
        ("app", "id"): "bundle_id",
        ("email-addr", "value"): "string",
        ("configuration-profile", "id"): "string",
    }

    def _load_stix2(self, bundle: dict, fname: str) -> None:
        objs = bundle.get("objects", [])
        malware = {o["id"]: o.get("name", "") for o in objs if o.get("type") == "malware"}
        ind_to_mal: dict[str, str] = {}
        for o in objs:
            if o.get("type") == "relationship" and o.get("source_ref", "").startswith("indicator--"):
                ind_to_mal[o["source_ref"]] = malware.get(o.get("target_ref", ""), "")
        default_name = next(iter(malware.values()), fname)
        for o in objs:
            if o.get("type") != "indicator":
                continue
            for m in self._STIX_RE.finditer(o.get("pattern", "")):
                obj_type, prop, value = m.group(1), m.group(2), m.group(3).replace("\\'", "'")
                t = self._STIX_TYPE_MAP.get((obj_type, prop))
                if not t:
                    continue
                if t == "url":
                    value = re.sub(r"^[a-zA-Z]+://", "", value)
                camp = ind_to_mal.get(o.get("id", ""), "") or default_name
                self._add(t, value, "critical", o.get("name", "") or f"STIX: {obj_type}:{prop}",
                          camp, camp, fname)

    def _add(self, t: str, value: str, severity: str, note: str, set_name: str, campaign: str, source: str) -> None:
        t = t.strip().lower()
        value = value.strip()
        if t not in VALID_TYPES or not value:
            return
        if t in ("domain",):
            value = value.lower().replace("[.]", ".").lstrip("*.").rstrip(".")
        if t == "sha256":
            value = value.lower()
        self.indicators.append(Indicator(t, value, severity, note, set_name, campaign, source))

    def of_type(self, *types: str) -> list[Indicator]:
        return [i for i in self.indicators if i.type in types]

    def process_map(self) -> dict[str, Indicator]:
        return {i.value: i for i in self.of_type("process")}

    def sha256_map(self) -> dict[str, Indicator]:
        return {i.value: i for i in self.of_type("sha256")}

    def count_by_type(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.indicators:
            out[i.type] = out.get(i.type, 0) + 1
        return out

    def byte_regex(self) -> Optional[re.Pattern]:
        if self._byte_regex is not None:
            return self._byte_regex
        parts: list[str] = []
        self._group_map = {}
        for idx, ind in enumerate(self.of_type("domain", "url", "ip", "file_path", "string", "regex", "bundle_id")):
            g = f"g{idx}"
            v = ind.value
            if ind.type == "domain":
                pat = r"(?<![A-Za-z0-9\-])" + re.escape(v) + r"(?![A-Za-z0-9\-])"
            elif ind.type == "ip":
                pat = r"(?<![0-9.])" + re.escape(v) + r"(?![0-9])"
            elif ind.type == "bundle_id":
                pat = r"(?<![A-Za-z0-9.\-])" + re.escape(v) + r"(?![A-Za-z0-9\-])"
            elif ind.type == "regex":
                try:
                    re.compile(v.encode())
                except re.error:
                    continue
                pat = v
            else:
                pat = re.escape(v)
            parts.append(f"(?P<{g}>{pat})")
            self._group_map[g] = ind
        if not parts:
            return None
        self._byte_regex = re.compile("|".join(parts).encode("utf-8"), re.IGNORECASE)
        return self._byte_regex

    def indicator_for_match(self, m: re.Match) -> Optional[Indicator]:
        g = m.lastgroup
        return self._group_map.get(g) if g else None


def default_database(extra_files: Iterable[str] = ()) -> IOCDatabase:
    db = IOCDatabase()
    db.load_builtin()
    for f in extra_files:
        db.load_file(f)
    return db
