from __future__ import annotations

import datetime as _dt
import html
import json

from .engine import remediation_plan
from .models import SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL, ScanResult

VERDICT_COLOR = {"ok": "#2e7d32", "low": "#1565c0", "medium": "#c79100", "high": "#e65100", "critical": "#b00020"}


def to_json(result: ScanResult) -> str:
    level, text = result.verdict()
    data = {
        "generated": _dt.datetime.now().isoformat(timespec="seconds"),
        "input": result.root,
        "verdict": {"level": level, "text": text},
        "device": result.device.__dict__,
        "stats": {k: v for k, v in result.stats.items() if k != "errors"},
        "findings": [f.to_dict() for f in result.findings],
        "remediation_plan": remediation_plan(result),
        "limitations": result.limitations,
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


def to_html(result: ScanResult) -> str:
    e = html.escape
    level, text = result.verdict()
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITIES}
    d = result.device
    rows = []
    for f in result.findings:
        rows.append(f"""
<details class="f" {'open' if f.severity in ('critical', 'high') else ''}>
  <summary><span class="sev" style="background:{SEVERITY_COLOR[f.severity]}">{SEVERITY_LABEL[f.severity]}</span>
  <span class="cat">{e(f.category)}</span> {e(f.title)}</summary>
  <p>{e(f.description)}</p>
  {f'<p class="src">Файл: <code>{e(f.source_file)}</code></p>' if f.source_file else ''}
  {f'<pre>{e(f.evidence)}</pre>' if f.evidence else ''}
</details>""")
    plan = []
    for step in remediation_plan(result):
        items = "".join(f"<li>{e(s)}</li>" for s in step["steps"])
        plan.append(f"<section class='adv'><h3>{e(step['title'])}</h3><ol>{items}</ol></section>")
    stats = "".join(f"<tr><td>{e(str(k))}</td><td>{e(str(v))}</td></tr>"
                    for k, v in result.stats.items() if k != "errors")
    lim = "".join(f"<li>{e(x)}</li>" for x in result.limitations)
    chips = "".join(f"<span class='chip' style='border-color:{SEVERITY_COLOR[s]};color:{SEVERITY_COLOR[s]}'>"
                    f"{SEVERITY_LABEL[s]}: {counts[s]}</span>" for s in SEVERITIES)
    return f"""<!doctype html><html lang="uk"><head><meta charset="utf-8">
<title>Звіт sysdiagnose — {e(d.model or 'iPhone')}</title>
<style>
body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;color:#1c1c1e;background:#fafafa}}
h1{{font-size:24px;margin-bottom:4px}} h2{{margin-top:32px;border-bottom:1px solid #ddd;padding-bottom:4px}}
.verdict{{padding:14px 18px;border-radius:10px;color:#fff;background:{VERDICT_COLOR[level]};font-weight:600}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin:12px 0}}
.grid div{{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:8px 12px}}
.grid b{{display:block;font-size:12px;color:#666;font-weight:500}}
.chip{{display:inline-block;border:1px solid;border-radius:12px;padding:1px 10px;margin:2px 4px 2px 0;font-size:13px}}
details.f{{background:#fff;border:1px solid #e3e3e3;border-radius:8px;margin:8px 0;padding:8px 12px}}
summary{{cursor:pointer;font-weight:600}} .sev{{color:#fff;border-radius:4px;padding:1px 6px;font-size:12px;margin-right:6px}}
.cat{{color:#666;font-weight:400;margin-right:6px}} pre{{background:#f3f3f3;padding:8px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-all}}
.src{{color:#555;font-size:13px}} .adv{{background:#fff;border-left:4px solid #2e7d32;padding:4px 14px;margin:10px 0;border-radius:4px}}
table{{border-collapse:collapse}} td{{border-bottom:1px solid #eee;padding:2px 12px 2px 0;font-size:13px}}
</style></head><body>
<h1>Форензик-звіт по sysdiagnose</h1>
<div style="color:#666">Сформовано {_dt.datetime.now().strftime('%Y-%m-%d %H:%M')} · {e(result.root)}</div>
<p class="verdict">{e(text)}</p>
<div class="grid">
<div><b>Модель</b>{e(d.model or '—')}</div><div><b>iOS</b>{e(d.ios_version or '—')} ({e(d.build or '—')})</div>
<div><b>Дата sysdiagnose</b>{e(d.sysdiagnose_date or '—')}</div><div><b>Знахідок</b>{len(result.findings)}</div>
</div>{chips}
<h2>Знахідки</h2>{''.join(rows) or '<p>Знахідок немає.</p>'}
<h2>План виправлення</h2>{''.join(plan)}
<h2>Обмеження аналізу</h2><ul>{lim}<li>Відсутність знахідок не доводить відсутності зараження: сучасні
ланцюжки (DarkSword, Coruna) працюють у пам'яті та видаляють журнали. Людям із групи ризику рекомендується
професійний аналіз.</li></ul>
<h2>Статистика</h2><table>{stats}</table>
</body></html>"""
