# Mnemorvus user guide (2.6.1)

A personal research desk for defensive threat intelligence. The Graphite dashboard uses a near-black canvas, subtle blue controls, evidence-linked graphs and separate colors for review states. The app works on a CPU. Online collection is manual.

## Start

See **../INSTALL.txt** for Windows 11 and the 2.x upgrade. Keep the previous folder intact. Copy only your stopped app's **data** folder and **.env** to the new folder beside server.py. Existing decisions, documents and saved reports remain in research.sqlite. Older snapshots retain their original payload. Open a live profile and save a new report to see new analysis. The 2.x database is separate from the original Streamlit application.

- Windows with Python 3.13 installed and available on PATH or the py launcher · double-click **Start-Windows.cmd**. If installation fails, run it in Command Prompt to see the error.
- Ubuntu 22.04 with Python 3.10+ and python3-venv installed · run **bash start.sh** in the extracted folder.
- Docker · create a private **.env**, then run **docker compose up --build**. This uses a separate named volume. Recreate the container after editing settings.
- Open [the local app](http://127.0.0.1:8501). Press Ctrl+C in the terminal to stop. The native server listens on loopback. Keep it private. There is no account login or multi-user access control.

## Investigation history

Every accepted **Investigate** submission creates a separate local record, including repeat and zero-result searches. **Local only** saves the profile using any already available discovery results and draft. It spends no credits. Quick, Standard and Deep save on the server, even if you leave the page after the request has started. Keep the server terminal open. An interrupted process can leave a partial entry, which the next startup tries to reconstruct from saved evidence and the most recent progress checkpoint. Interrupted requests do not restart automatically.

Open **History** beneath Investigate, filter by search term or mode, then choose **Reopen**. All seven tabs use the frozen data. The selected tab survives a page refresh. **Live profile** returns to current archive data. The stored snapshot retains the evidence and metadata available at capture time, including validated Kimi text, discovery queries, citations, graph relationships, timeline, source checks and IOC verdicts. It does not contain original page binaries, credentials, full provider responses or a live copy of linked websites. Manual **Reports** saves and later refreshes are separate. Clicking a sample chip or a tab does not start an investigation.

**JSON** downloads the full snapshot. **View report** creates a readable summary for HTML export or printing. Snapshots are compressed JSON stored inside the local SQLite file, normally **data/research.sqlite**. They are retained without automatic expiry and can include excerpts from private PDFs. Treat them and any exports as sensitive. Back up the data folder while the app is stopped.

**Upgrading from v2.3**. Copy the previous data folder and .env from the stopped application before starting this release. On first startup the app attempts to recover the most recent cached discovery per subject with matching archive data. Entries marked **Reconstructed** use current archive evidence, so they can differ from the original view. A cached Kimi draft appears only when its cited excerpts still match. Earlier overwritten runs cannot be reproduced from the cache alone. Existing manually saved reports remain under Reports. Copying only .env creates a fresh history unless a custom data directory is configured.

## Investigate a name

Enter a public actor name and press **Investigate** once. Quick is selected on startup. The mode applies to the search form. Opening a topic chip or a saved report reads the archive. **Collect latest** is a separate manual feed and catalog refresh.

| Mode | Brave query limit | Candidate report reads | Optional Kimi planning and draft requests | Optional Kimi extraction requests |
| --- | ---: | ---: | ---: | ---: |
| Local only | 0 | 0 | 0 | 0 |
| Quick | 3 | 8 | 1 | up to 4 |
| Standard | 6 | 15 | 2 | up to 8 |
| Deep | 12 | 24 | 2 | up to 12 |

Extraction sends one request per eligible report and runs only with **Include Kimi**. A report is extracted once per subject and the result is stored, so repeat runs only pay for reports not yet extracted.

Limits apply per investigation. Provider calls for indexes, feeds, trackers and OTX are separate. Check your own usage dashboard. The app has no monthly spending cap. Cached full articles under 24 hours old can avoid re-reading a page. Repeating an online run can still consume search credits.

1. Start with **Collect latest** for the ATT&CK catalog. The investigator also works on a name outside the catalog. Use **Standard** for a new topic. With Brave enabled the app searches across the public web and ranks matches by name, source type, available references and publisher diversity. Each search requests up to 20 hits. No Brave key, a rejected first search or an empty initial candidate pool can trigger publisher feeds and index checks. Standard and Deep also query the Malpedia actor directory and recent public claims. OTX can receive the name when configured.
2. The app checks the archive and Malpedia bibliography and reads selected HTML reports and text PDFs. It considers spelling variants, ATT&CK aliases and explicit naming phrases. Only explicit name links from official sources and catalog names can automatically widen alias matching. Other name links stay visible for review. Review every link before merging actors. Similar labels can refer to overlapping groups. Missing evidence categories direct the next query. A sufficiently covered profile can end the search early.
3. **Include Kimi** is off by default. Quick requests a final draft when eligible evidence exists. Standard and Deep can additionally ask Kimi to prioritize fixed research questions using coverage and up to six public excerpts when Brave is working. Kimi cannot choose URLs, access your API keys or act on arbitrary instructions. The local search strategy continues if planning fails. A draft is accepted only when its citations and supporting excerpts pass checks. Recheck every conclusion. The live profile shows the most recent online run. History keeps each investigation separately.
4. **Discovery** shows the most recent online run, including exact search phrases, results, per-page outcomes, remaining gaps and model status. Hits and rejected links can recur across searches. A headline is a lead. A read means the document passed relevance checks. **Evidence** gives the publication, available passages, links and PDF page numbers. **Source checks** lists possible conflicts and claim issues. A profile can be preliminary even without an ATT&CK group ID.
5. Try the two cases in **examples/Reading-list.txt**. The links are optional bookmarks and never preload profiles. If discovery misses a report, use **Import research** for up to 12 direct links from supported publishers. Mixed batches identify unsupported links. For other sources you can import a trusted, authorized local text PDF under an accurate title.

### Source handling

| Category | Examples | Treatment |
| --- | --- | --- |
| Authoritative | FBI IC3, CISA, CERT-In, NCSC UK | Prioritize advisories and report the scope of their observations. |
| Established research | The DFIR Report, Unit 42, Microsoft, Check Point, Bitdefender | Prefer dedicated reports and original observations. |
| Independent reporting | BleepingComputer, GovInfoSecurity, The Register | Check references and common reporting origins. The label describes a publisher type. |
| New publisher | Eligible public articles or PDFs found through Brave | Surface as provisional evidence. Exclude from automatic alias expansion, recognized source counts, key findings and indicator extraction. |
| Tracker record | RansomLook, ransomware.live | Count public listings separately. Never infer a confirmed breach from a listing. |

The new-publisher reader requires a relevant search result, an eligible public HTTPS editorial path and sufficient matching body text. It checks public addresses before connecting, validates TLS, limits redirects to the same publisher hostname with optional www, removes query strings and limits response size. It does not use cookies, execute site scripts or follow links from new publishers. Public requests expose your network address to publishers. Some legitimate pages will fail these checks. Direct URL imports remain restricted to recognized publisher paths. Review provisional results before relying on any model summary.

A multi-actor report can contribute a dedicated section or repeated references even if its headline omits the subject. Indicators from a general roundup are withheld from that subject's profile. The global indicator repository may contain entries for other subjects. A profile label expresses available coverage. It cannot confirm attribution.

## Tradecraft, source support and the report

New in 2.5. With **Include Kimi**, each eligible public report is read once and a fixed form is filled in for the subject. The form covers ATT&CK techniques, tools, malware families, targeted sectors and countries, motivation and dated activity. Every item must carry a literal quote from that report. Items are checked one by one and any item whose quote, technique ID or wording fails the check is dropped. Local PDFs, new publishers, passing mentions and reader messages are never sent. The model is not asked for indicators and nothing it returns enters the indicator inventory.

- **Investigate → Tradecraft** shows an actor card, techniques arranged by ATT&CK tactic, tools and malware. Select any item to read the supporting quotes and open the source. **Extract now** reads up to eight reports for the open subject. **ATT&CK Navigator layer** downloads a layer file for the MITRE ATT&CK Navigator.
- **Source support** is calculated locally from the documents that carry a quote. High means two or more independent source groups including an authoritative or established research source. Moderate means one authoritative or established research source group, or two or more other groups. Low is everything else. Catalog means the item comes only from the MITRE ATT&CK group record. It describes how well a statement is sourced. It is not a probability and it does not confirm attribution.
- Technique names are checked against the local ATT&CK catalog. Run **Collect latest** once so the catalog is present. Without it, techniques are kept as reported and cannot be grouped by tactic.
- **Kimi assessment** now receives the stored passages of up to fourteen reports and can return up to eight statements. The first is the bottom line. Each statement is validated separately, so one unsupported statement no longer discards the others.
- **Source groups.** A report that cites another archived report joins that report's group. The cited reports stay separate. The same article stored under two addresses is sent to Kimi and counted once.
- **Discovery** shows the extraction result, including how many items Kimi returned, how many passed the checks and why any request failed.
- **Extract now** and **Extract remaining** run in the background. The Tradecraft tab shows which report is being read and, at the end, how many items were returned, how many passed the checks and why any request failed. Each extraction is saved as its own History entry marked Extraction. Earlier History entries are never changed.
- **Platforms targeted or abused** lists products and services the subject logged in to or abused, such as a hypervisor or identity provider. They are kept apart from the tools the subject brought.
- Different spellings of one tool or malware family are shown once with the other spellings beside it. Software from the MITRE ATT&CK group record is listed as Catalog when no collected report quotes it.
- Navigation lists, related-post headlines and sign-up prompts are removed from stored page text before any check runs. A CVE numbered later than a report's own publication year is ignored for that report.
- **Kimi assessment** in Discovery reports how many statements were kept and why any were dropped.
- **View report** follows a fixed order. Bottom line, key judgments, actor card, how they operate, who they target, vulnerabilities, relationships, indicator evidence, activity, source checks and gaps, then sources and method. Empty sections are left out. Snapshots saved by 2.4 open as before and show no tradecraft.

## New in 2.6

**Pages that were refused or misread**
- The page reader now keeps the part of a page that holds most of its article text. Sites that mark only their related-post cards as articles, or keep the text outside the main area, are read correctly.
- When a publisher refuses the request, Mnemorvus tries the Internet Archive's stored copy once, with retries. A report read that way keeps its original address and is labelled **Archived copy** with the capture date. The copy can be older than the live page. At most six archive lookups are made per investigation, and a failed lookup is not repeated for 24 hours.
- The CISA advisory feed is read from the archive when CISA refuses the request. The Sources page shows **Archived copy** for it.
- A stored report that holds almost no text is read again once a day until it has text.
- **Import research → Import saved page** stores a page you saved from your browser. Use it for a page that both the site and the archive fail to give. Enter the page's public address and choose the saved .html file.

**What changed**
- History shows a one-line summary of what each investigation added compared with the previous one for the same actor.
- **Compare** two History entries of the same actor to see new, removed and changed reports, names, techniques, tools, malware, platforms, sectors, countries, activity, CVEs, indicators and judgments. An open actor shows a notice when the live profile differs from the last saved investigation.

**Watchlist**
- **Watch** an actor from its header. Up to ten actors can be watched. Watched actors are re-checked when you select **Collect latest**, at most once every 20 hours each.
- Each watched actor has two switches. **Use Kimi on re-checks** is on by default when Kimi is configured. Kimi is used only when a new report was read, with up to four extraction requests and one assessment per actor, and at most 30 Kimi requests per collection for the whole watchlist. **Use Brave searches on re-checks** is off by default and allows up to three queries per actor.
- A re-check is saved to History, marked Watchlist re-check, only when something changed. The Daily brief leads with what changed for watched actors.

**Indicator checks with VirusTotal**
- **Check pending with VirusTotal** looks up pending indicators in the background, 40 at a time, one lookup every 16 seconds, with a ceiling of 450 lookups a day for the free key. Only the indicator value is sent. Select **Stop** to end a run early.
- An indicator is approved automatically only when VirusTotal reports five or more malicious verdicts and at least one recognized research or official publisher cites it. Indicators seen only in community pulses keep their VirusTotal verdict and stay Pending for you to review. Nothing is rejected automatically.
- Automatic approvals are tagged **Auto-approved**. Your own review always wins. An indicator you reject or reset is never approved automatically again.

**Hunt pack**
- **Investigate → Hunt** lists KQL queries for Microsoft Sentinel. Indicator queries are built from approved indicators only, from fixed templates with no model involved, for DeviceNetworkEvents, DeviceFileEvents, DeviceProcessEvents, EmailEvents, EmailUrlInfo, SigninLogs with AADNonInteractiveUserSignInLogs, CommonSecurityLog, Syslog and SecurityEvent.
- **Draft hunts with Kimi** uses one paid request to draft behaviour hunts for up to eight quoted techniques. Each draft shows the report quote it rests on and is marked draft and untested. A draft that contains an IP address, domain, URL or hash, or that uses a table outside the list, is dropped.
- **Download .kql** saves every query in one file. The report gains a **What to hunt** section. No query has been executed by Mnemorvus. Review and test each one in your own workspace.

## Brave Search and the relationship explorer

To enable Brave, add this variable to the existing .env file beside server.py and replace the placeholder locally.

```dotenv
BRAVE_SEARCH_API_KEY=your_key_here
```

Restart Mnemorvus. Under **Sources → Optional connections**, Configured means that a value is present. A successful search confirms access. If the button still says Set up Brave, check the spelling, the folder and whether Windows added .txt to the filename.

- **Investigate → Brave Search** sends one search request with the actor name and a threat research context. It requests up to 20 results. The app keeps matching links on eligible publication paths, removes duplicate URLs and attempts to read up to ten eligible pages not already held in full. Headlines can remain when full text is unavailable. A Brave match is a discovery lead. The actual publisher is the evidence source.
- **Find research** includes one Brave request when configured. Use either action for a single query. Running both uses two requests. **Collect latest**, ordinary local search and **Refresh actor** do not use your Brave quota. Search matches and errors appear after collection and in Sources history. A quota response or key rejection leaves the archive available.
- **Investigate → Relationships** opens a local, interactive 2D map. The center is the subject. Branches organize reported connections into categories. Select a colored point, then View evidence to check the original record. Dotted paths connect indicators with sources that list them. A line does not establish control of infrastructure or prove attribution. Unverified tracker listings have their own group.
- Drag the background to move, scroll to zoom, use the percentage to reset, or choose Expand. Search a node by name or value. Choose a category to focus and Show all to return. The large view pages through dense profiles. The dashboard, offline HTML report and printout use a compact selection. In HTML, select a leaf to jump to the first supporting citation. The app and HTML are dark. Print uses a light palette for readability.

## Reviewing a case

1. **Refresh actor** updates trackers, checks the actor directory and follows public references. **Find research** combines recent feeds, available publisher searches, Malpedia bibliography and one Brave request when configured. **Query as malware** is a separate family lookup.
2. **Timeline** distinguishes publication dates, activity and tracker observations. Investigate any contradictory claims before reporting them.
3. In **Indicators**, filter by multiple publishers or source groups and review each value, date and context before approval. Approval is global per value. Only approved items enter the CSV. The HTML report includes pending values with their status, and excludes rejected values from its indicator table. Full JSON snapshots include rejected evidence too.
4. **View report** allows a local snapshot, optional Kimi draft, self-contained HTML download, JSON or Print / PDF. Save the snapshot before exporting to preserve it in Reports. Local PDF excerpts and sensitive evidence can appear in exports. Keep all exports private.

### Coverage

| Action | Sources and scope |
| --- | --- |
| Daily research | Microsoft Security, Google Threat Intelligence / Mandiant, Unit 42, Cisco Talos, ESET WeLiveSecurity, Kaspersky Securelist, SentinelLabs, Sophos X-Ops, Check Point Research, Proofpoint, Huntress, Red Canary and The DFIR Report |
| Public advisories | CISA advisories including available StopRansomware posts, UK NCSC and CERT-In. Recent feed or index entries only. Up to ten research pages per daily run across all feeds. |
| Public site searches | SOCRadar, SOC Prime, Cyble, CybelAngel, The DFIR Report, Unit 42, Securelist and Check Point Research. Publisher support varies. Fortra, Bitdefender, Comparitech, The Register and others also have supported direct paths. |
| Catalogs | MITRE Enterprise ATT&CK STIX group and relationship refresh approximately weekly on daily runs. Malpedia name lookups and a supported-link bibliography cache per UTC day during investigations. |
| Ransomware | RansomLook and ransomware.live tracker records. Public RSS is the default for ransomware.live. A configured API key selects its API instead. No direct leak-site requests, stolen material or authenticated forums. |
| Indicators | Feodo Tracker daily, ThreatFox daily or by family, URLhaus by tag, OTX pulses by actor. Metadata checks on demand. No samples downloaded and no new scans submitted. |
| Vulnerabilities | CISA KEV with a fallback to the CISA GitHub mirror. Search under Sources by CVE, vendor or product. The previous snapshot remains when refresh fails. A matching CVE in a report is contextual evidence only. |

RSS, structured HTML, PDF text and remote API formats can change. Some websites require JavaScript or block automated requests. Skips and missing keys appear in Sources. A zero result means the selected checks yielded no usable match. Check the publisher directly if coverage matters. For an offline example, search **N0n**. Nine dated research notes and four candidate hashes are included from the 2.0.1 case. They are labeled and are separate from live collection. A fresh installation also includes limited starter material for other topics.

### Optional settings

Keep existing values in **.env**. Add just the optional lines you want from **.env.example** and restart. Never send credentials to another person to troubleshoot.

| Setting | Use |
| --- | --- |
| KIMI_REASONING_EFFORT | Optional. low, high or max for K3 models. Defaults to low. K3 always reasons and its own default is max, which made requests exceed the time limit. Leave unset for older models. |
| AI_PROVIDER=kimi, KIMI_API_KEY, KIMI_MODEL | Only model provider. Default model kimi-k3.1-pro. The fixed endpoint is https://api.moonshot.ai/v1/chat/completions. No base URL variable required. Empty AI_PROVIDER disables AI. |
| BRAVE_SEARCH_API_KEY | Optional wider web discovery. Receives the public subject, search keywords and selected related names during online investigations or manual web searches. |
| RANSOMWARE_LIVE_API_KEY | Optional keyed recent victims endpoint. Leave blank for RSS. |
| OTX_API_KEY | AlienVault OTX pulse and indicator search during actor refresh and online investigations |
| ABUSECH_AUTH_KEY | ThreatFox, URLhaus and individual MalwareBazaar hash metadata |
| VIRUSTOTAL_API_KEY | Individual hash, IP or domain metadata |
| GREYNOISE_API_KEY | Individual IPv4 Community lookup |
| URLSCAN_API_KEY | Existing domain scan search |
| TELEGRAM_API_ID, TELEGRAM_API_HASH, TELEGRAM_CHANNELS | Separate optional local reader. Comma-separated authorized channel names. |

Use **Assess with Kimi & save** for a paid, on-demand draft. This first extracts tradecraft from up to six reports not yet extracted, then sends the subject and stored passages from up to fourteen public research or reference documents. Public text can contain identifiers. The reader, local PDFs, pulses and raw tracker claims are excluded. Never use a confidential term for online discovery or model requests. The app verifies evidence IDs, literal support excerpts and numeric references. These checks cannot verify the reasoning. Unsupported results fall back to a saved local report with a warning. No model output enters the indicator inventory. Provider limits, pricing and availability depend on your account. No quotas are assumed.

Each optional indicator lookup sends the chosen value to the named provider, including values you select from local PDFs. These results are transient and do not change the verdict. Censys, Netlas and Pulsedive are outside this release.

### Interpretation and limits

- Source type and review guidance explain how to evaluate a record. Public research publishers can be grouped by publisher identity, named upstream work, direct links to archived reports or identical summaries. These are conservative dependency signals. Groups may merge independent work or miss syndicated content. Local files count as separate evidence but do not add a verified publisher.
- Indicator overlap uses exact normalized values. Table headings and labeled text sections guide extraction. Some file names, shared services and benign artifacts can resemble indicators. Passing mentions in multi-actor research cannot supply actor-specific IOCs. Record dates can represent publication or observation. Never assume present-day maliciousness.
- The timeline uses explicit English full dates or ISO dates near activity verbs. It can miss events or pick a reporting date. Undated items stay in Evidence. Claim checks compare matching wording and stated periods, highlight potentially inconsistent encryption accounts and look for duplicate names, denials or discussion of inflated counts. Different periods and counts are kept separate. Neither repeated listings nor a count discrepancy establishes a breach or deception.
- PDF text extraction uses a separate Python process with a 23-second timeout, 12 MB maximum and an 80-page limit. Page references are one-based physical pages. Text retention is limited per page. There is no OCR, password handling or image interpretation. Import trusted files only. The worker is not a security sandbox. Original PDF bytes are not persisted. Retain your originals.
- Store the private data directory on an encrypted disk. SQLite, .env and exported files are unencrypted. Back up only when stopped. Do not share session files. Revoke any Telegram session previously shared and create a fresh login. From the app folder use **.venv\Scripts\python.exe reader.py login** on Windows or **.venv/bin/python reader.py login** on Linux. Local reader sync is separate and limited to permitted channels. Reader messages stay out of actor reports.

### Verification

From the extracted directory run **.venv\Scripts\python.exe -m unittest discover -s tests** on Windows or **.venv/bin/python -m unittest discover -s tests** on Linux. Tests use disposable databases, generated PDFs and simulated third-party responses. They exercise a previously unseen actor, duplicate and contradictory reporting, citations, private text exclusion, catalog matching and upgrades. They do not check real provider credentials or current website availability.
