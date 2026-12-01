<div align="center">

# 🔍 iOS Sysdiagnose Forensics

**Десктопний форензик-аналізатор sysdiagnose iPhone. Шукає сліди DarkSword, Coruna, Pegasus, Operation Triangulation та джейлбрейку і видає план виправлення.**

[![tests](https://github.com/floridapint/forensicsdarksword/actions/workflows/tests.yml/badge.svg)](https://github.com/floridapint/forensicsdarksword/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

<img src="docs/screenshots/summary.png" alt="Зведення: вердикт і головні знахідки" width="900">

</div>

---

## Можливості

- 🖥️ **GUI на tkinter**, не потребує встановлення залежностей. Є режим CLI для пакетної перевірки.
- 🗡️ **Виявлення DarkSword**:
  - JavaScriptCore всередині `mediaplaybackd`, `configd`, `wifid`, `securityd`, `UserEventAgent`;
  - збій WebKit/GPU, а невдовзі збій `mediaplaybackd`;
  - артефакти GHOSTBLADE, GHOSTKNIFE та GHOSTSABER.
- 🪸 **Виявлення Coruna / PLASMAGRID**: ін'єкція в `powerd`, рядки та C2-домени імпланту.
- 🧬 **IOC-рушій**: домени, IP, URL, шляхи, рядки, regex, SHA-256. Імпортує STIX2 у форматі [MVT](https://github.com/mvt-project/mvt).
- 📜 **Unified logs**: власний розпаковувач LZ4 для `*.tracev3` шукає IOC прямо в системних журналах.
- 🛠️ **План виправлення**: кроки за пріоритетом, складені на основі знайденого.
- 📄 **Звіти** у форматах HTML і JSON.
- 🇺🇦 **Інтерфейс, звіти та поради українською.**

## Скріншоти

| Знахідки з доказами та порадами | План виправлення |
|---|---|
| <img src="docs/screenshots/findings.png" alt="Вкладка «Знахідки»" width="440"> | <img src="docs/screenshots/remediation.png" alt="Вкладка «План виправлення»" width="440"> |

Скріншоти зроблені на синтетичному «зараженому» архіві з `tests/make_sample.py`.

## Швидкий старт

```bash
git clone https://github.com/floridapint/forensicsdarksword.git
cd forensicsdarksword
python main.py
```

На Windows можна просто двічі клацнути `run.bat` або виконати `py main.py`.

Необов'язкова залежність `lz4` помітно пришвидшує глибокий аналіз unified logs:

```bash
pip install -r requirements.txt
```

## Як зняти sysdiagnose з iPhone

1. Одночасно натисніть **обидві кнопки гучності та бічну кнопку** на 1–1,5 секунди. Телефон коротко завібрує.
2. Зачекайте близько 10 хвилин.
3. Відкрийте **Параметри → Приватність і безпека → Аналітика й покращення → Дані аналітики**.
4. Знайдіть файл `sysdiagnose_….tar.gz` і через «Поширити» перенесіть його на комп'ютер (AirDrop, «Файли», пошта).

## Використання

### GUI

1. **📦 Відкрити архів…**: виберіть `sysdiagnose_….tar.gz`. Якщо архів уже розпакований, виберіть **📁 Відкрити теку…**.
2. За бажанням додайте свіжі індикатори кнопкою **🧬 Завантажити IOC** і текстові журнали кнопкою **📄 Дод. файл логів**.
3. Для перевірки unified logs увімкніть **«Глибокий аналіз unified logs»**.
4. Натисніть **▶ Аналіз**.

Результати розкладені по вкладках:
- «Зведення» — вердикт і головні знахідки;
- «Знахідки» — список із фільтром і пошуком;
- «План виправлення»;
- «База IOC»;
- «Журнал / обмеження».

Звіт експортується кнопками **Експорт HTML** / **Експорт JSON**.

### CLI

```bash
python main.py --cli sysdiagnose.tar.gz --deep --html report.html --json report.json
python main.py --cli ./sysdiagnose_folder --iocs pegasus.stix2 predator.stix2
```

| Параметр | Опис |
|---|---|
| `--cli PATH` | Архів `.tar.gz` / `.tgz` / `.tar` / `.zip` або тека |
| `--deep` | Розпаковувати й перевіряти unified logs (`*.tracev3`) |
| `--iocs FILE…` | Додаткові IOC: STIX2 або JSON у форматі проєкту |
| `--extra-log FILE…` | Текстові журнали, наприклад вивід `log show` |
| `--html` / `--json` | Куди зберегти звіт |

**Коди виходу:** `0` — чисто або низький ризик, `1` — підозріло, `2` — високий ризик, `3` — знайдено IOC.

## Що перевіряється

| Джерело | Перевірка |
|---|---|
| **Версія iOS** | Вразливі діапазони DarkSword (18.4–18.7.2; виправлено в 18.7.3 / 26.3) та Coruna (13.0–17.2.1) |
| **`ps.txt`** | Відомі імена імплантів; процеси, запущені з `/private/var/tmp`, `/private/var/db`, `/var/mobile/Library` тощо |
| **`shutdown.log`** | Процеси, що затримують перезавантаження (методика Kaspersky та Amnesty) |
| **`*.ips`, panic** | JavaScriptCore у системних демонах; сторонні бібліотеки в демонах; збої WebKit, GPU, `mediaplaybackd`, BlastDoor, `powerd`; паніки ядра; повна відсутність crash-логів |
| **Усі файли** | Побайтовий пошук IOC, зокрема шаблону робочого каталогу GHOSTKNIFE `/tmp/<uuid>.<n>/STORAGE` |
| **`*.tracev3`** | Розпакування LZ4 і пошук IOC в unified logs |
| **SQLite (powerlog)** | Історія процесів: імена з IOC і нестандартні шляхи |
| **plist** | Профілі конфігурації, MDM, VPN, проксі, кореневі сертифікати; стан Режиму блокування |
| **Хеші** | SHA-256 файлів звіряються з хешами з IOC |

Не кожен збіг зі шляхом джейлбрейку — справжній артефакт: банківські застосунки самі перевіряють, чи є `/var/jb`. Тому збіги в контексті `sandbox deny` автоматично знижуються до «низького» рівня.

## Індикатори компрометації

Вбудована база лежить у [`sysdiag_forensics/iocs/builtin.json`](sysdiag_forensics/iocs/builtin.json):

| Набір | Джерело |
|---|---|
| DarkSword (UNC6353, UNC6748, PARS Defense) | Google GTIG, Lookout (березень 2026) |
| Coruna / PLASMAGRID (UNC6353, UNC6691) | Google GTIG (березень 2026) |
| Operation Triangulation | Kaspersky (2023) |
| Pegasus (історичні імена процесів) | Amnesty International (2021) |
| Джейлбрейк / Frida / SSH | Загальновідомі артефакти |

Формат запису:

```json
{
  "sets": [{
    "name": "MySet",
    "campaign": "Campaign name",
    "source": "Where it came from",
    "indicators": [
      {"type": "domain", "value": "evil.example", "severity": "critical", "note": "C2"}
    ]
  }]
}
```

Підтримувані типи: `domain`, `url`, `ip`, `process`, `file_path`, `string`, `regex`, `sha256`, `bundle_id`.

Актуальні STIX2-індикатори є в [mvt-project/mvt-indicators](https://github.com/mvt-project/mvt-indicators) та [AmnestyTech/investigations](https://github.com/AmnestyTech/investigations).

## Структура проєкту

```
├── main.py                      # точка входу (GUI / CLI)
├── run.bat                      # запуск подвійним кліком у Windows
├── docs/screenshots/            # скріншоти для README
├── sysdiag_forensics/
│   ├── analyzers.py             # усі детектори
│   ├── archive.py               # безпечне розпакування архівів
│   ├── engine.py                # оркестрація аналізу
│   ├── gui.py                   # інтерфейс tkinter
│   ├── ioc.py                   # база IOC, імпорт STIX2
│   ├── models.py                # Finding, DeviceInfo, ScanResult
│   ├── remediation.py           # поради з виправлення
│   ├── report.py                # експорт HTML / JSON
│   ├── tracev3.py               # розпаковувач LZ4 для unified logs
│   └── iocs/builtin.json        # вбудовані індикатори
└── tests/
    ├── make_sample.py           # генератор синтетичних sysdiagnose
    └── test_scan.py             # автотести
```

## Тести

```bash
python -m unittest discover -s tests -t . -v
```

Щоб подивитися програму вручну, згенеруйте тестові архіви `infected.tar.gz` та `clean.tar.gz`:

```bash
python tests/make_sample.py samples
```

## Обмеження

- **«Нічого не знайдено» ≠ «пристрій чистий».** DarkSword працює лише в пам'яті й зникає після перезавантаження, а імпланти GHOSTBLADE та GHOSTKNIFE видаляють crash-логи.
- Значення, які iOS позначає в unified logs як `<private>`, програмі недоступні. Для повного пошуку виконайте на macOS `log show --archive system_logs.logarchive > logs.txt` і додайте файл через «Дод. файл логів».
- Вбудована база IOC містить лише публічно опубліковані індикатори.

## Джерела

- [Google GTIG — DarkSword iOS exploit chain](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain)
- [Google GTIG — Coruna: powerful iOS exploit kit](https://cloud.google.com/blog/topics/threat-intelligence/coruna-powerful-ios-exploit-kit)
- [Lookout — DarkSword](https://security.lookout.com/blog/darksword)
- [Amnesty International — Forensic Methodology Report: Pegasus](https://www.amnesty.org/en/latest/research/2021/07/forensic-methodology-report-how-to-catch-nso-groups-pegasus/)
- [Kaspersky — Operation Triangulation](https://securelist.com/operation-triangulation/109842/)

## Застереження

Інструмент призначений для перевірки **власних** пристроїв, а також пристроїв, власник яких дав на це згоду.

## Ліцензія

[MIT](LICENSE)
