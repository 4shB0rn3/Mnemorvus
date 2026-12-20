<div align="center">

# Mnemorvus

**An evidence-first threat intelligence desk that runs on your own machine.**

Type a threat actor's name. Get a sourced profile, ATT&CK tradecraft, checked indicators, a readable report and ready-to-run Microsoft Sentinel hunts — where every claim links back to the sentence it came from.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)
![Version](https://img.shields.io/badge/version-2.6.1-informational)
![Tests](https://img.shields.io/badge/tests-188%20passing-brightgreen)

</div>

<!-- DEMO VIDEO: in GitHub's web editor, drag your .mp4 onto the blank line below.
     GitHub uploads it and replaces it with a player link. -->


![Tradecraft tab for Akira](docs/screenshots/tradecraft-akira.png)

---

## Why this exists

Information about a threat actor is spread across vendor blogs, government PDFs, news sites and catalogs, often under different names. Collecting it by hand takes hours. Asking a chatbot is faster but risky: language models fill gaps with confident guesses, and a made-up technique or date in a threat report causes real harm.

Mnemorvus takes the middle path. An AI model does the reading, but it is only allowed to **point** at text, never to **claim** on its own. Plain code checks every item it returns against the stored report, and anything that cannot be found word for word is dropped.

## What you get

| Tab | What it shows |
| --- | --- |
| **Profile** | Other names, first and last dated activity, targeted sectors and countries, motive, an assessment with quotes |
| **Tradecraft** | Techniques on the MITRE ATT&CK map, tools, malware and platforms, each with a support label |
| **Relationships** | Graph of actor, tools, malware, techniques and reports |
| **Evidence** | Every stored report and passage the profile rests on |
| **IOCs** | Hashes, IPs and domains found in reports, with VirusTotal verdicts and review state |
| **Hunt** | Sentinel KQL built only from approved indicators, plus drafted behaviour hunts |
| **Timeline / Source checks / Discovery** | Dated events, contradictions and inflated figures, and a full trace of what was searched, read and refused |

Plus: **History** (every investigation frozen as a snapshot), **what changed** since the previous run, a **watchlist** that re-checks up to 10 actors daily, and an **exportable report** (HTML / print / JSON).

## How it works

```
 Find ──► Read ──► Clean ──► Group ──► Extract ──► Check ──► Profile ──► Assess
 Brave,   HTML,    drop      source    Kimi fills  literal   merge,     Kimi writes
 feeds,   PDF,     sidebars, groups,   a form per  quote?    label      statements,
 catalogs archive  headers   tiers     report      real ID?  support    each checked
```

1. **Find** — Brave searches aimed at what the profile is still missing, plus publisher feeds, ransomware trackers, MITRE ATT&CK and Malpedia.
2. **Read** — pages and PDFs are split into passages. Refused pages are retried through the Internet Archive.
3. **Clean** — sidebars, "related posts", sign-up boxes and repeated PDF headers are removed; multi-actor reports are narrowed to this actor.
4. **Group** — reports that cite each other count as one **source group**, so ten reposts of one blog are one source, not ten.
5. **Extract** — the model fills a fixed form per report: techniques, tools, malware, platforms, sectors, countries, dates.
6. **Check** — kept only if the quote is literally in the report, the technique ID exists, the name is inside its quote and numbers appear in the text.
7. **Profile** — items merged across reports and labelled:

| Label | Meaning |
| --- | --- |
| **High** | Two or more separate source groups, at least one an official or established research publisher |
| **Moderate** | One strong publisher, or two or more separate groups |
| **Low** | Only weaker sources, such as a single news story |
| **Catalog** | Only the MITRE ATT&CK catalog lists it |

Labels describe how well the evidence is collected, not whether a claim is true.

**Indicators never come from the model.** They are found by pattern in report text, then checked on VirusTotal. Auto-approval requires enough malicious detections **and** at least one known security vendor among them; anything else stays *Pending* for a human. Manual decisions always win.

![Discovery tab](docs/screenshots/discovery-scattered-spider.png)

## Hunt pack

Approved indicators become Sentinel KQL from fixed templates (so the syntax is always valid) for:

`DeviceFileEvents` · `DeviceProcessEvents` · `DeviceNetworkEvents` · `EmailEvents` · `EmailUrlInfo` · `SigninLogs` · `AADNonInteractiveUserSignInLogs` · `CommonSecurityLog` · `Syslog` · `SecurityEvent`

The model can also draft **behaviour hunts** from the profile's techniques. These are checked for allowed tables and basic structure and are always labelled **Draft · untested** — review before running.

![Hunt tab](docs/screenshots/hunt-pack-scattered-spider.png)

## Quick start

**Requirements:** Python 3.10+ (3.13 on Windows) or Docker. No GPU.

```bash
git clone https://github.com/4shB0rn3/Mnemorvus.git
cd Mnemorvus
cp .env.example .env        # then add your keys
```

| Platform | Start |
| --- | --- |
| Docker | `docker compose up --build` |
| Ubuntu | `bash start.sh` |
| Windows | double-click `Start-Windows.cmd` |

Open **http://127.0.0.1:8501**. The server listens on localhost only and has no login, so keep it private.

## Configuration

All settings live in `.env` (never committed). Copy `.env.example` and fill what you have.

| Key | Needed for | Required |
| --- | --- | --- |
| `KIMI_API_KEY` | Extraction, assessment, hunt drafts | For AI features |
| `BRAVE_SEARCH_API_KEY` | Web search | Recommended |
| `VIRUSTOTAL_API_KEY` | Indicator triage (free tier works) | Optional |
| `OTX_API_KEY`, `ABUSECH_AUTH_KEY` | Extra indicator sources | Optional |
| `RANSOMWARE_LIVE_API_KEY` | Ransomware tracker (public RSS without it) | Optional |
| `GREYNOISE_API_KEY`, `URLSCAN_API_KEY` | Single-value lookups | Optional |
| `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_CHANNELS` | Local reader for authorized channels | Optional |

Set `AI_PROVIDER=` (empty) to run with no model at all — the app still collects, groups and shows evidence.

## Investigation modes

| Mode | Brave queries | Report reads | Kimi extraction |
| --- | ---: | ---: | ---: |
| Local only | 0 | 0 | 0 |
| Quick | 3 | 8 | up to 4 |
| Standard | 6 | 15 | up to 8 |
| Deep | 12 | 24 | up to 12 |

A report is extracted once per actor and stored, so repeat runs only pay for new reports.

## Project layout

```
server.py            FastAPI app: endpoints, background jobs, local token
discovery.py         Investigation loop: gaps, query plan, budgets, trace
sources.py           All outbound requests: feeds, Brave, publishers, Kimi, archive
evidence.py          Aliases, passage scoping, sidebar and PDF header removal
extract.py           Tradecraft extraction, validation, aggregation
analysis21.py        Source groups, contradictions, number and CVE checks
archive.py           Database, documents, indicators, profile builder
ranking.py           Kimi assessment and query planning
changes.py           What changed between two snapshots
watch.py             Watchlist and daily re-checks
triage.py            VirusTotal lookups and approval rule
hunt.py              KQL templates and draft checks
logbook.py           Investigation history snapshots
reader.py            Optional Telegram reader
static/              Browser UI (plain JavaScript, no build step)
tests/               188 tests
docs/USER-GUIDE.md   Full operating manual
```

## Tests

```bash
pip install -r requirements.txt pytest
python -m pytest tests -q
```

## Limits

- Support labels measure collected evidence, not truth. Attribution still needs an analyst.
- Some publishers block automated reading; the Discovery tab shows which, and why.
- Behaviour hunts are model drafts and must be reviewed before use.
- Single-user, localhost tool. Not hardened for exposure to a network.

## Responsible use

Mnemorvus is a defensive research tool. It reads public reports and only the channels and files you are authorized to access. Investigation snapshots and exports can contain excerpts from private material — treat them as sensitive.

## License

No license is granted. The code is public to read and learn from; all rights are reserved by the author. Contact me before reusing it.

---

Built by **Abein Varghese Titus** · [Medium](https://medium.com/@0x4bein) · [GitHub](https://github.com/4shB0rn3)
