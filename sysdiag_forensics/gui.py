from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from . import __version__
from .analyzers import Cancelled
from .engine import remediation_plan, run_scan
from .ioc import default_database
from .models import SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL, Finding, ScanResult
from .remediation import ADVICE
from .report import VERDICT_COLOR, to_html, to_json

APP_TITLE = "iOS Sysdiagnose Forensics — пошук DarkSword, Coruna, Pegasus"
ALL_LEVELS = "усі"


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1280x820")
        self.minsize(1000, 640)
        self.iocs = default_database()
        self.input_path: Optional[str] = None
        self.extra_logs: list[str] = []
        self.result: Optional[ScanResult] = None
        self._q: "queue.Queue[tuple]" = queue.Queue()
        self._cancel = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self._visible: list[Finding] = []

        self._style()
        self._build()
        self._refresh_ioc_tab()
        self.after(100, self._poll)

    def _style(self) -> None:
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        base = ("Segoe UI", 10)
        self.option_add("*Font", base)
        st.configure("Treeview", rowheight=24, font=base)
        st.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        st.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
        st.configure("H.TLabel", font=("Segoe UI", 12, "bold"))

    def _build(self) -> None:
        top = ttk.Frame(self, padding=(10, 8))
        top.pack(fill="x")
        ttk.Button(top, text="📦 Відкрити архів…", command=self.open_archive).pack(side="left")
        ttk.Button(top, text="📁 Відкрити теку…", command=self.open_folder).pack(side="left", padx=4)
        ttk.Separator(top, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(top, text="🧬 Завантажити IOC (STIX2/JSON)…", command=self.load_iocs).pack(side="left")
        ttk.Button(top, text="📄 Дод. файл логів…", command=self.add_extra_log).pack(side="left", padx=4)
        self.deep_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Глибокий аналіз unified logs (повільно)", variable=self.deep_var).pack(side="left", padx=8)

        self.export_json_btn = ttk.Button(top, text="Експорт JSON", command=self.export_json, state="disabled")
        self.export_json_btn.pack(side="right")
        self.export_html_btn = ttk.Button(top, text="Експорт HTML", command=self.export_html, state="disabled")
        self.export_html_btn.pack(side="right", padx=4)
        self.stop_btn = ttk.Button(top, text="■ Стоп", command=self.stop, state="disabled")
        self.stop_btn.pack(side="right", padx=4)
        self.run_btn = ttk.Button(top, text="▶ Аналіз", style="Accent.TButton", command=self.start, state="disabled")
        self.run_btn.pack(side="right", padx=4)

        info = ttk.Frame(self, padding=(10, 0))
        info.pack(fill="x")
        self.path_var = tk.StringVar(value="Виберіть sysdiagnose_*.tar.gz або розпаковану теку")
        ttk.Label(info, textvariable=self.path_var, foreground="#555").pack(side="left")
        self.extra_var = tk.StringVar(value="")
        ttk.Label(info, textvariable=self.extra_var, foreground="#555").pack(side="right")

        prog = ttk.Frame(self, padding=(10, 6))
        prog.pack(fill="x")
        self.pbar = ttk.Progressbar(prog, mode="determinate", maximum=1000)
        self.pbar.pack(fill="x")
        self.status_var = tk.StringVar(value="Готово до роботи")
        ttk.Label(prog, textvariable=self.status_var, foreground="#444").pack(anchor="w")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self._build_summary()
        self._build_findings()
        self._build_plan()
        self._build_ioc()
        self._build_log()

    def _text(self, parent, **kw) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        t = tk.Text(frame, wrap="word", relief="flat", padx=12, pady=10, background="#ffffff", **kw)
        sb = ttk.Scrollbar(frame, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        t.tag_configure("h1", font=("Segoe UI", 15, "bold"), spacing3=6)
        t.tag_configure("h2", font=("Segoe UI", 12, "bold"), spacing1=10, spacing3=4)
        t.tag_configure("muted", foreground="#666")
        t.tag_configure("mono", font=("Consolas", 9), background="#f3f3f3", lmargin1=8, lmargin2=8)
        t.tag_configure("item", lmargin1=18, lmargin2=34)
        for s in SEVERITIES:
            t.tag_configure(f"sev_{s}", foreground=SEVERITY_COLOR[s], font=("Segoe UI", 10, "bold"))
        t.configure(state="disabled")
        return t

    def _build_summary(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Зведення")
        self.verdict_lbl = tk.Label(tab, text="Аналіз ще не виконувався", anchor="w", justify="left",
                                    font=("Segoe UI", 12, "bold"), fg="white", bg="#607d8b", padx=14, pady=12,
                                    wraplength=1150)
        self.verdict_lbl.pack(fill="x", pady=(8, 6))
        self.summary_txt = self._text(tab)
        self._write(self.summary_txt, [
            ("Як зняти sysdiagnose на iPhone\n", "h1"),
            ("1. Одночасно натисніть і відпустіть обидві кнопки гучності та бічну кнопку (≈1–1,5 с). "
             "Телефон коротко завібрує.\n", "item"),
            ("2. Зачекайте ~10 хвилин.\n", "item"),
            ("3. «Параметри → Приватність і безпека → Аналітика й покращення → Дані аналітики» → "
             "файл sysdiagnose_….tar.gz → «Поширити» (AirDrop / Файли / пошта на комп'ютер).\n", "item"),
            ("4. Відкрийте архів у цій програмі й натисніть «Аналіз».\n\n", "item"),
            ("Що перевіряється\n", "h2"),
            ("• версія iOS проти вразливих діапазонів DarkSword (18.4–18.7.2) та Coruna (13.0–17.2.1);\n"
             "• ps.txt — процеси з нестандартних каталогів, відомі імена імплантів (Pegasus тощо);\n"
             "• shutdown.log — процеси, що затримують перезавантаження (метод Kaspersky/Amnesty);\n"
             "• звіти про збої — JavaScriptCore всередині mediaplaybackd/configd/wifid/securityd (DarkSword), "
             "ін'єкції в powerd (Coruna), збої WebKit/GPU/BlastDoor, паніки ядра;\n"
             "• побайтовий пошук доменів, IP, шляхів і рядків з IOC в усіх файлах;\n"
             "• unified logs (.tracev3) — за бажанням, з розпакуванням LZ4;\n"
             "• бази SQLite (powerlog) — історія процесів; профілі конфігурації/MDM; Режим блокування.\n", "item"),
        ])

    def _build_findings(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Знахідки")
        bar = ttk.Frame(tab, padding=(0, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="Мінімальний рівень:").pack(side="left")
        self.filter_var = tk.StringVar(value=ALL_LEVELS)
        cb = ttk.Combobox(bar, textvariable=self.filter_var, state="readonly", width=14,
                          values=[ALL_LEVELS] + [SEVERITY_LABEL[s] for s in SEVERITIES])
        cb.pack(side="left", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda e: self._fill_tree())
        ttk.Label(bar, text="Пошук:").pack(side="left", padx=(12, 0))
        self.search_var = tk.StringVar()
        ent = ttk.Entry(bar, textvariable=self.search_var, width=30)
        ent.pack(side="left", padx=6)
        ent.bind("<KeyRelease>", lambda e: self._fill_tree())
        self.count_var = tk.StringVar()
        ttk.Label(bar, textvariable=self.count_var, foreground="#555").pack(side="right")

        pw = ttk.PanedWindow(tab, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw)
        cols = ("sev", "cat", "title")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for c, t, w in (("sev", "Рівень", 100), ("cat", "Категорія", 150), ("title", "Знахідка", 420)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, stretch=(c == "title"))
        for s in SEVERITIES:
            self.tree.tag_configure(s, foreground=SEVERITY_COLOR[s])
        sb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        pw.add(left, weight=3)
        right = ttk.Frame(pw)
        self.detail_txt = self._text(right)
        pw.add(right, weight=4)

    def _build_plan(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="План виправлення")
        self.plan_txt = self._text(tab)
        self._write(self.plan_txt, [("План з'явиться після аналізу.", "muted")])

    def _build_ioc(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="База IOC")
        self.ioc_txt = self._text(tab)

    def _build_log(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Журнал / обмеження")
        self.log_txt = self._text(tab)

    @staticmethod
    def _write(t: tk.Text, parts: list[tuple[str, str]], clear: bool = True) -> None:
        t.configure(state="normal")
        if clear:
            t.delete("1.0", "end")
        for text, tag in parts:
            t.insert("end", text, tag or ())
        t.configure(state="disabled")

    def open_archive(self) -> None:
        p = filedialog.askopenfilename(title="Архів sysdiagnose",
                                       filetypes=[("sysdiagnose", "*.tar.gz *.tgz *.tar *.zip"), ("Усі файли", "*.*")])
        if p:
            self._set_input(p)

    def open_folder(self) -> None:
        p = filedialog.askdirectory(title="Розпакована тека sysdiagnose")
        if p:
            self._set_input(p)

    def _set_input(self, p: str) -> None:
        self.input_path = p
        self.path_var.set(f"Джерело: {p}")
        self.run_btn.configure(state="normal")

    def load_iocs(self) -> None:
        paths = filedialog.askopenfilenames(title="Файли IOC (STIX2 .stix2/.json або формат програми)",
                                            filetypes=[("IOC", "*.stix2 *.json"), ("Усі файли", "*.*")])
        added = 0
        for p in paths:
            try:
                added += self.iocs.load_file(p)
            except Exception as e:
                messagebox.showerror("Помилка IOC", f"{os.path.basename(p)}: {e}")
        if paths:
            self._refresh_ioc_tab()
            self.status_var.set(f"Завантажено індикаторів: {added}")

    def add_extra_log(self) -> None:
        paths = filedialog.askopenfilenames(title="Текстові журнали (вивід `log show`, логи тощо)")
        self.extra_logs.extend(paths)
        if self.extra_logs:
            self.extra_var.set(f"Дод. файлів логів: {len(self.extra_logs)}")

    def start(self) -> None:
        if not self.input_path or (self._worker and self._worker.is_alive()):
            return
        self._cancel.clear()
        self.run_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.export_html_btn.configure(state="disabled")
        self.export_json_btn.configure(state="disabled")
        self.pbar["value"] = 0
        deep = self.deep_var.get()
        path = self.input_path
        extra = list(self.extra_logs)

        def work() -> None:
            try:
                res = run_scan(path, self.iocs, deep_logs=deep, extra_logs=extra,
                               progress=lambda m, f: self._q.put(("progress", m, f)),
                               is_cancelled=self._cancel.is_set)
                self._q.put(("done", res))
            except Cancelled:
                self._q.put(("cancelled",))
            except Exception as e:
                self._q.put(("error", f"{type(e).__name__}: {e}"))

        self._worker = threading.Thread(target=work, daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._cancel.set()
        self.status_var.set("Зупинка…")

    def _poll(self) -> None:
        last_progress = None
        try:
            while True:
                msg = self._q.get_nowait()
                if msg[0] == "progress":
                    last_progress = msg
                elif msg[0] == "done":
                    self._finish()
                    self._show_result(msg[1])
                elif msg[0] == "cancelled":
                    self._finish()
                    self.status_var.set("Аналіз зупинено")
                elif msg[0] == "error":
                    self._finish()
                    self.status_var.set("Помилка")
                    messagebox.showerror("Помилка аналізу", msg[1])
        except queue.Empty:
            pass
        if last_progress:
            _, m, f = last_progress
            self.status_var.set(m if len(m) < 160 else m[:157] + "…")
            self.pbar["value"] = int(f * 1000)
        self.after(100, self._poll)

    def _finish(self) -> None:
        self.run_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _show_result(self, res: ScanResult) -> None:
        self.result = res
        self.export_html_btn.configure(state="normal")
        self.export_json_btn.configure(state="normal")
        level, text = res.verdict()
        self.verdict_lbl.configure(text=text, bg=VERDICT_COLOR[level])
        counts = {s: sum(1 for f in res.findings if f.severity == s) for s in SEVERITIES}
        self.status_var.set("Готово. " + ", ".join(f"{SEVERITY_LABEL[s]}: {counts[s]}" for s in SEVERITIES))
        d = res.device
        parts: list[tuple[str, str]] = [
            ("Пристрій\n", "h1"),
            (f"Модель: {d.model or '—'}\niOS: {d.ios_version or '—'}  (збірка {d.build or '—'})\n"
             f"Дата sysdiagnose: {d.sysdiagnose_date or '—'}\n", ""),
            ("\nПідсумки\n", "h2"),
        ]
        for s in SEVERITIES:
            parts.append((f"{SEVERITY_LABEL[s]}: {counts[s]}\n", f"sev_{s}"))
        top = [f for f in res.findings if f.severity in ("critical", "high")]
        if top:
            parts.append(("\nГоловне\n", "h2"))
            for f in top[:15]:
                parts.append((f"• [{SEVERITY_LABEL[f.severity]}] ", f"sev_{f.severity}"))
                parts.append((f"{f.title}\n", "item"))
        parts.append(("\nСтатистика\n", "h2"))
        for k, v in res.stats.items():
            if k != "errors":
                parts.append((f"{k}: {v}\n", "muted"))
        self._write(self.summary_txt, parts)
        self._fill_tree()
        self._fill_plan(res)
        log: list[tuple[str, str]] = [("Обмеження аналізу\n", "h1")]
        log += [(f"• {x}\n", "item") for x in res.limitations]
        log.append(("• Відсутність знахідок не доводить відсутності зараження: DarkSword працює в пам'яті, "
                    "а імпланти видаляють crash-логи.\n", "item"))
        if res.stats.get("errors"):
            log.append(("\nПомилки\n", "h2"))
            log += [(e + "\n", "mono") for e in res.stats["errors"]]
        self._write(self.log_txt, log)
        self.nb.select(0)

    def _fill_tree(self) -> None:
        self.tree.delete(*self.tree.get_children())
        if not self.result:
            return
        flt = self.filter_var.get()
        max_rank = 99
        for s in SEVERITIES:
            if SEVERITY_LABEL[s] == flt:
                max_rank = SEVERITIES.index(s)
        q = self.search_var.get().strip().lower()
        self._visible = [f for f in self.result.findings if f.rank <= max_rank and
                         (not q or q in (f.title + f.description + f.evidence + f.category).lower())]
        for i, f in enumerate(self._visible):
            self.tree.insert("", "end", iid=str(i), values=(SEVERITY_LABEL[f.severity], f.category, f.title),
                             tags=(f.severity,))
        self.count_var.set(f"Показано: {len(self._visible)} з {len(self.result.findings)}")

    def _on_select(self, _e=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        f = self._visible[int(sel[0])]
        parts: list[tuple[str, str]] = [
            (f"{SEVERITY_LABEL[f.severity]}  ·  {f.category}\n", f"sev_{f.severity}"),
            (f"{f.title}\n", "h1"),
            (f"{f.description}\n", ""),
        ]
        if f.campaign:
            parts.append((f"\nКампанія / сімейство: {f.campaign}\n", "muted"))
        if f.source_file:
            parts.append((f"Файл: {f.source_file}\n", "muted"))
        if f.evidence:
            parts.append(("\nДокази\n", "h2"))
            parts.append((f.evidence + "\n", "mono"))
        if f.remediation:
            parts.append(("\nЩо робити\n", "h2"))
            seen = set()
            for k in sorted(f.remediation, key=lambda k: ADVICE.get(k, {}).get("priority", 99)):
                if k in seen or k not in ADVICE:
                    continue
                seen.add(k)
                parts.append((f"{ADVICE[k]['title']}\n", "h2"))
                for s in ADVICE[k]["steps"]:
                    parts.append((f"• {s}\n", "item"))
        self._write(self.detail_txt, parts)

    def _fill_plan(self, res: ScanResult) -> None:
        parts: list[tuple[str, str]] = [("План виправлення\n", "h1"),
                                        ("Кроки відсортовані за пріоритетом і складені за знайденими ознаками.\n", "muted")]
        for i, step in enumerate(remediation_plan(res), 1):
            parts.append((f"{i}. {step['title']}\n", "h2"))
            for s in step["steps"]:
                parts.append((f"• {s}\n", "item"))
        self._write(self.plan_txt, parts)

    def _refresh_ioc_tab(self) -> None:
        by_set: dict[str, dict[str, int]] = {}
        for ind in self.iocs.indicators:
            by_set.setdefault(ind.set_name, {})
            by_set[ind.set_name][ind.type] = by_set[ind.set_name].get(ind.type, 0) + 1
        parts: list[tuple[str, str]] = [(f"Завантажено індикаторів: {len(self.iocs.indicators)}\n", "h1"),
                                        ("Джерела: " + ", ".join(self.iocs.loaded_sources) + "\n", "muted")]
        for name, types in by_set.items():
            parts.append((f"{name}\n", "h2"))
            parts.append((", ".join(f"{t}: {n}" for t, n in sorted(types.items())) + "\n", "item"))
        parts.append(("\nАктуальні IOC у форматі STIX2 можна завантажити з репозиторіїв "
                      "mvt-project/mvt-indicators та AmnestyTech/investigations (кнопка «Завантажити IOC»).\n", "muted"))
        self._write(self.ioc_txt, parts)

    def export_html(self) -> None:
        if not self.result:
            return
        p = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html")],
                                         initialfile="sysdiagnose_report.html")
        if p:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(to_html(self.result))
            if messagebox.askyesno("Звіт збережено", f"{p}\n\nВідкрити в браузері?"):
                webbrowser.open("file:///" + p.replace("\\", "/"))

    def export_json(self) -> None:
        if not self.result:
            return
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")],
                                         initialfile="sysdiagnose_report.json")
        if p:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(to_json(self.result))
            self.status_var.set(f"JSON збережено: {p}")


def main() -> None:
    app = App()
    app.title(f"{APP_TITLE}  v{__version__}")
    app.mainloop()
