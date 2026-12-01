from __future__ import annotations

import argparse
import sys


def cli(argv: list[str]) -> int:
    from sysdiag_forensics.engine import remediation_plan, run_scan
    from sysdiag_forensics.ioc import default_database
    from sysdiag_forensics.models import SEVERITY_LABEL
    from sysdiag_forensics.report import to_html, to_json

    ap = argparse.ArgumentParser(description="Форензик-аналіз sysdiagnose iPhone")
    ap.add_argument("--cli", required=True, metavar="PATH", help="архів або тека sysdiagnose")
    ap.add_argument("--html", help="зберегти звіт у HTML")
    ap.add_argument("--json", help="зберегти звіт у JSON")
    ap.add_argument("--iocs", nargs="*", default=[], help="додаткові файли IOC (STIX2 / JSON)")
    ap.add_argument("--extra-log", nargs="*", default=[], help="додаткові текстові журнали")
    ap.add_argument("--deep", action="store_true", help="розпаковувати unified logs (.tracev3)")
    a = ap.parse_args(argv)

    db = default_database(a.iocs)
    last = [""]

    def prog(m: str, f: float) -> None:
        if m.split(":")[0] != last[0]:
            last[0] = m.split(":")[0]
            print(f"[{int(f * 100):3d}%] {m}", file=sys.stderr)

    res = run_scan(a.cli, db, deep_logs=a.deep, extra_logs=a.extra_log, progress=prog)
    level, text = res.verdict()
    d = res.device
    print(f"\nПристрій: {d.model}  iOS {d.ios_version} ({d.build})")
    print(f"ВЕРДИКТ [{level}]: {text}\n")
    for f in res.findings:
        print(f"[{SEVERITY_LABEL[f.severity]:9}] {f.category}: {f.title}")
    print("\nПлан виправлення:")
    for i, s in enumerate(remediation_plan(res), 1):
        print(f"  {i}. {s['title']}")
    if res.limitations:
        print("\nОбмеження:")
        for x in res.limitations:
            print("  -", x)
    for target, render in ((a.html, to_html), (a.json, to_json)):
        if target:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(render(res))
    return {"critical": 3, "high": 2, "medium": 1}.get(level, 0)


if __name__ == "__main__":
    if "--cli" in sys.argv:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        sys.exit(cli(sys.argv[1:]))
    from sysdiag_forensics.gui import main
    main()
