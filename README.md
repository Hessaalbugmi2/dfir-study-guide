<div align="center">

# 🛡️ DFIR Lab Field Guide

### Incident Response & Threat Hunting — Study Notes

*A spoiler-free methodology guide for multi-host intrusion investigation labs*

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-1a73e8?style=for-the-badge)
![Wireshark](https://img.shields.io/badge/Network-Wireshark-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Sysmon](https://img.shields.io/badge/Endpoint-Sysmon-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Host-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-c0392b?style=for-the-badge)

</div>

---

> [!IMPORTANT]
> **No answers here.** This guide contains **no questions, answers, IOCs, IPs, filenames or flags** from any lab.
> It teaches the *method*: where to look, which tool to use, and the traps that cost points.

<div dir="rtl">

### 🇸🇦 نبذة

هذا الدليل مخصص لمن سيخوض اختبار تحقيق جنائي رقمي واستجابة للحوادث (DFIR) يتضمن عدة أجهزة (خادم ويب Linux، جهاز Windows، خادم ملفات، وحدة تحكم بالنطاق) مع أدلة من **Wazuh** و **PCAP** و **Sysmon** و **KAPE**.
لا يحتوي على أي إجابات — فقط **المنهجية، الأدوات، والأخطاء الشائعة** التي يجب تجنبها.

</div>

---

## 📑 Table of Contents

1. [Mindset & Workflow](#-1-mindset--workflow)
2. [Your Toolkit](#-2-your-toolkit)
3. [Wazuh / DQL Hunting](#-3-wazuh--dql-hunting)
4. [Network Forensics — Wireshark](#-4-network-forensics--wireshark)
5. [Windows Endpoint Forensics](#-5-windows-endpoint-forensics)
6. [Linux Server Forensics](#-6-linux-server-forensics)
7. [Malicious Document Analysis](#-7-malicious-document-analysis)
8. [Executable (PE) Triage](#-8-executable-pe-triage)
9. [Threat Intel & OSINT](#-9-threat-intel--osint)
10. [MITRE ATT&CK Mapping](#-10-mitre-attck-mapping)
11. [Incident Response Lifecycle](#-11-incident-response-lifecycle)
12. [Traps That Cost Points](#-12-traps-that-cost-points)

---

## 🧭 1. Mindset & Workflow

```mermaid
flowchart LR
    A[📂 Inventory evidence] --> B[🔎 Find the attacker IP]
    B --> C[🕒 Build a timeline per host]
    C --> D[🔗 Correlate sources]
    D --> E[🎯 Map to MITRE]
    E --> F[🧯 Recommend IR actions]
```

| Step | What to do |
|---|---|
| **1. Inventory** | List every evidence source first: SIEM, PCAPs, `.evtx` logs, triage collections (KAPE), tools folder. |
| **2. Pivot on the attacker** | Find one external IP that keeps appearing. Every later query gets easier once you filter on it. |
| **3. One timeline per host** | Write down time + event + source. Attacks follow a story: *recon → access → enumeration → escalation → persistence → objective*. |
| **4. Correlate** | A single log line is a lead; **two independent sources** agreeing is an answer. |
| **5. Read the question twice** | "first", "before compromise", "exactly as it appears", "system local time", "as reported by tool X" — each word changes the answer. |

> [!TIP]
> Keep a scratch file open. Every confirmed fact (time, user, file, command) will be reused by later questions.

---

## 🧰 2. Your Toolkit

| Tool | Use it for |
|---|---|
| **Wazuh (Discover)** | Centralised alerts from Linux + Windows agents. Fastest way to search everything. |
| **Wireshark** | PCAP timing, HTTP objects, stream reconstruction, encrypted-session patterns. |
| **PowerShell `Get-WinEvent`** | Querying raw `.evtx` files (Sysmon, Security, System, PowerShell). |
| **EvtxECmd / Timeline Explorer** | Bulk-parse `.evtx` to CSV and filter visually. |
| **KAPE output** | Snapshot of files that existed on disk at collection time. |
| **olevba (oletools)** | Static VBA macro extraction from Office docs — never open the doc in Word. |
| **pestudio** | PE imports, strings, compile timestamp, indicators. |
| **CyberChef** | Decode base64 / hex / URL-encoding, convert timestamps. |
| **WHOIS / RDAP** | IP ownership, netblock (CIDR), country. |

---

## 🔍 3. Wazuh / DQL Hunting

### Core query patterns

```text
agent.name:<HOST>
agent.name:*PARTIAL*                         # wildcard when you're unsure of the exact name
agent.name:<HOST> and data.srcip:<IP>
agent.name:<HOST> and rule.id:<ID>
agent.name:<HOST> and full_log:"exact phrase"
agent.name:<HOST> and not full_log:"tool-name"
data.win.system.eventID:<ID>
data.win.eventdata.commandLine:*keyword*
```

### Workflow tricks

| Trick | Why |
|---|---|
| **Fix the time range first** | Default is "last 24 hours". Lab data is usually older → set *Last 2 years* or an **Absolute** range. |
| **Add columns** | Left panel → search field → click **➕**. `full_log`, `rule.id`, `rule.description`, `rule.mitre.id` are gold. |
| **Field "details" popup** | Click a field name to see its **top values** — instant distinct counts. |
| **Exclude-and-repeat** | To count distinct values: add `and not field:value`, re-run, until 0 hits. |
| **Sort oldest first** | Click the **Time** header. "First" questions live at the bottom of the default view. |
| **Expand a document** | The `>` arrow shows every field — always read the raw `full_log`. |
| **Look up a rule** | ☰ → *Server management* → *Rules* → search the ID to read its definition. |

### Phrase vs wildcard

> [!WARNING]
> Wazuh tokenises text. `full_log:"word"` matches whole tokens only; a filename like `abc_def.c` is **one token**, so `"abc_def"` returns nothing.
> Use the full token (`"abc_def.c"`) or a wildcard (`*abc_def*`). If a query returns 0 hits, **don't trust it — rephrase it**.

### Alerts vs archives

| Index | Contains |
|---|---|
| `wazuh-alerts-*` | Only events that **matched a rule**. Normal "200 OK" traffic may be missing. |
| `wazuh-archives-*` | **Every** ingested log line (if enabled). Use it to confirm "first" or "how many" answers. |

### Reading timestamps

| Field | Meaning |
|---|---|
| `timestamp` | When **Wazuh received** the event (can lag by seconds). |
| `predecoder.timestamp` / time inside `full_log` | When the **host itself** wrote the log → this is "system local time". |

---

## 🌐 4. Network Forensics — Wireshark

### Must-know settings

| Action | How |
|---|---|
| Real clock time | **View → Time Display Format → UTC Date and Time of Day** (`Ctrl+Alt+7`) |
| Exact packet time | Expand **Frame** → *Arrival Time* / *UTC Arrival Time* |
| Extract downloaded files | **File → Export Objects → HTTP** |
| Rebuild a conversation | Right-click → **Follow → TCP Stream** |
| Per-connection overview | **Statistics → Conversations → TCP** |

### Display filters

```text
http.request
http.request.uri contains "keyword"
http.response && ip.src == <IP>
tcp.port == <PORT>
tcp.dstport == 22 && tcp.flags.syn == 1 && tcp.flags.ack == 0     # every new SSH connection
frame contains "string"
ip.addr == <IP> && !(tcp.port == 3389)
```

### Analysing encrypted SSH without decrypting it

SSH payloads are encrypted, but **sizes and timing leak behaviour**:

| Pattern after `New Keys` | Typical meaning |
|---|---|
| Small client ↔ server pair | Service request / accept |
| Client request → server reply of a *repeated* size | Authentication attempt → same-size reply = same result (usually failure) |
| A reply of a **different, smaller** size, then large bursts both ways | Authentication **success** → shell opens |
| Nothing after key exchange, server FIN ~120 s later | Client never authenticated (e.g. host-key prompt left unanswered → `LoginGraceTime`) |

> [!CAUTION]
> A PCAP shows what **one client** did. Client-side limits (e.g. how many password prompts a CLI gives) are **not** the server's policy. For server rules, read the **server's own auth logs**.

---

## 🪟 5. Windows Endpoint Forensics

### Key Event IDs

| Source | ID | Meaning |
|---|---|---|
| Sysmon | **1** | Process creation (Image, CommandLine, ParentImage, User, Hashes) |
| Sysmon | **3** | Network connection |
| Sysmon | **11** | File created |
| Sysmon | **13** | Registry value set |
| Sysmon | **23 / 26** | File deleted |
| System | **7045** | A service was installed |
| Security | **4624 / 4625** | Logon success / failure |
| Security | **4688** | Process creation (native) |
| PowerShell | **4104** | Script-block logging — the actual code that ran |

### Fast `Get-WinEvent` (read fields, not messages)

Reading `.Message` on thousands of events is slow. Filter by **ID + time** and read `.Properties[n]`:

```powershell
# Sysmon 11 — files created in a time window
Get-WinEvent -FilterHashtable @{Path=".\Sysmon.evtx"; Id=11; StartTime="M/D/YYYY HH:MM"; EndTime="M/D/YYYY HH:MM"} |
  ForEach-Object { "{0} | {1} | {2}" -f $_.TimeCreated, $_.Properties[4].Value, $_.Properties[5].Value }

# System 7045 — every service ever installed
Get-WinEvent -FilterHashtable @{Path=".\System.evtx"; Id=7045} |
  ForEach-Object { "{0} | {1} | {2}" -f $_.TimeCreated, $_.Properties[0].Value, $_.Properties[1].Value }

# PowerShell 4104 — script blocks mentioning a keyword
Get-WinEvent -FilterHashtable @{Path=".\PS.evtx"; Id=4104} |
  Where-Object { $_.Message -match "keyword" } | Select-Object TimeCreated, Message
```

| Sysmon ID | Useful `Properties[]` index |
|---|---|
| 1 | `[4]` Image · `[10]` CommandLine · `[20]` ParentImage |
| 11 | `[4]` Image · `[5]` TargetFilename · `[7]` User |
| 13 | `[5]` Image · `[6]` TargetObject · `[7]` Details |

### Patterns worth recognising

| You see… | It usually means… |
|---|---|
| Office app → `powershell.exe` / `cmd.exe` child | Macro execution |
| `net.exe` → `net1.exe` pairs | Every `net` command spawns `net1` — count once |
| Service whose binary is `cmd.exe /c echo x > \\.\pipe\x` | Named-pipe impersonation (*getsystem*-style escalation) |
| Auto-start service running from a user-writable path | Persistence |
| Registry `...\Services\<NAME>\ImagePath` write | Service configuration — the key is the path **without** the value name |
| `Zone.Identifier` stream on a file | File came from the internet (Mark-of-the-Web) |

> [!NOTE]
> A service has a **key name** (registry) and a **display name** (Event 7045 "Service Name"). Same time + same binary = same service, even if the names differ.

### KAPE vs logs

* **Logs** tell you what was **created / executed**.
* **KAPE** tells you what **still existed** at collection time.
* A file in the logs but missing from KAPE → it was deleted, moved or overwritten. Read the question: *created* ≠ *present*.

---

## 🐧 6. Linux Server Forensics

### Where things are recorded

| Evidence | Look for |
|---|---|
| sshd logs | `Failed password`, `Invalid user`, `Accepted password`, `maximum authentication attempts exceeded`, `Too many authentication failures`, `PAM N more authentication failures` |
| sudo logs | `user : TTY=… ; PWD=… ; USER=root ; COMMAND=…` — written **when the command starts** |
| Command logging (bash history forwarders) | `User <name> [<session>]: <N>  <command>` — usually written **after the command finishes** |
| Apache access log | `IP - - [time] "METHOD /path HTTP/x" status size "referer" "User-Agent"` |

### Reading SSH brute-force logs

| Concept | How to read it |
|---|---|
| One connection | Same `sshd[PID]` / same source port |
| Valid vs invalid user | `Failed password for <user>` vs `Failed password for invalid user <user>` — Wazuh uses **different rules** |
| Server's attempt limit | Look at a connection that ended with *"Too many authentication failures"* — `PAM N more` means **N + 1** total |
| Compromise time | Oldest `Accepted …` from the attacker → everything after it is post-compromise |

> [!TIP]
> Connections that end **without** a "too many failures" message were closed by the **client** — don't use them to infer the server limit.

### Command-history quirks

* The `N` before a command is its **history number** → `1` = first command in that session.
* A long-running command (e.g. one that opens a new shell) may **never** appear in history if the session is never exited — the sudo log is your fallback.
* A new session ID right after a privilege change = the elevated shell.

### User-Agent forensics

```text
Mozilla/5.0 (<OS details>) <Engine>/<ver> <Browser>/<ver>
             └── OS lives here        └── browser lives here
```

| Token | Meaning |
|---|---|
| `X11; Linux x86_64` | Linux desktop |
| `Windows NT 10.0` | Windows 10/11 |
| `Macintosh; Intel Mac OS X` | macOS |
| `Gecko/… Firefox/…` | Firefox |
| `AppleWebKit … Chrome/…` | Chromium family (Chrome, Edge `Edg/`, Opera `OPR/`) |
| Tool names (`Nmap`, `sqlmap`, `Nikto`, scanners…) | Automated — **even if the UA starts with "Mozilla"** |

> [!WARNING]
> Many tools put `Mozilla/5.0` in their UA. Never count "browser" requests by `Mozilla` alone — break the traffic down by **every** distinct UA, and check timing (tools fire many requests per second; humans don't).

### Apache module tooling

* `apxs -c` compiles a module from C source, `-i` installs it.
* Malicious modules are loaded by Apache itself → look for unusual handler paths in access logs right after installation.

---

## 📄 7. Malicious Document Analysis

```text
1. Wireshark → File → Export Objects → HTTP → save the document (DON'T open it)
2. pip install oletools
3. olevba <document>
```

| olevba section | What to read |
|---|---|
| Source code | Auto-run subs, the dropper routine, hard-coded URLs/paths |
| **AutoExec** rows | `AutoOpen`, `Document_Open` → runs on open |
| **Suspicious** rows | `CreateObject`, `Shell`, `Run`, `powershell`… with olevba's own description |
| **IOC** rows | URLs, IPs, executable names |

> [!NOTE]
> Fake "error / conversion failed" message boxes are a classic lure — every button often leads to the same malicious path.

---

## 🧬 8. Executable (PE) Triage

| Question type | How to answer |
|---|---|
| Imported DLLs | pestudio → **libraries** (or search the bytes for `*.dll` names) |
| Strings & offsets | pestudio → **strings** (offset column) |
| Compile timestamp | pestudio → **compiler-stamp** |
| Hashes | pestudio, HashMyFiles, or `Get-FileHash` |

### Quick PowerShell equivalents

```powershell
$b = [IO.File]::ReadAllBytes("sample.exe")

# Compile timestamp (PE header TimeDateStamp, UTC)
$pe = [BitConverter]::ToInt32($b, 0x3C)
[DateTimeOffset]::FromUnixTimeSeconds([BitConverter]::ToUInt32($b, $pe + 8)).UtcDateTime

# File offset of a string
$t = [Text.Encoding]::ASCII.GetString($b)
"0x{0:X8}" -f $t.IndexOf("SearchString")
```

> [!TIP]
> **Sanity-check offsets against file size** (`0x` + size in hex). Any offset past the end of the file is impossible.
> Payload generators often reuse old templates → an "ancient" compile date is normal, not an error.

---

## 🌍 9. Threat Intel & OSINT

| Need | Source |
|---|---|
| IP owner, netblock, country | `whois <IP>`, ARIN/RIPE **RDAP**, who.is |
| GeoIP | Wazuh `GeoLocation.*` fields on events |
| Tool ↔ threat-group links | **attack.mitre.org/software/** → *Groups That Use This Software* |

### CIDR quick math

A WHOIS record may list **several** CIDRs for one range — pick the one that **contains** the IP.

| Prefix | Fixed bits | Second-octet block size |
|---|---|---|
| `/8` | 8 | whole first octet |
| `/9` | 9 | 128 |
| `/10` | 10 | 64 |
| `/11` | 11 | 32 |
| `/16` | 16 | exactly one second-octet value |

---

## 🎯 10. MITRE ATT&CK Mapping

| Behaviour | Technique family |
|---|---|
| Phishing attachment / link | **T1566** Phishing |
| User opens the file | **T1204** User Execution |
| VBA / PowerShell / shell | **T1059.x** Command & Scripting Interpreter |
| Password guessing | **T1110** Brute Force |
| Valid stolen accounts | **T1078** Valid Accounts |
| Account / group discovery | **T1087** / **T1069** |
| Abusing sudo / UAC | **T1548.x** Abuse Elevation Control |
| Token impersonation | **T1134.x** Access Token Manipulation |
| Credential files / LSASS | **T1003.x** OS Credential Dumping |
| New service | **T1543.003** Windows Service |
| New local account | **T1136** Create Account |
| Deleting evidence | **T1070.x** Indicator Removal |
| Web-server module / web shell | **T1505.x** Server Software Component |

> [!TIP]
> When a question asks which rule **was triggered**, don't guess from theory — **filter on `rule.mitre.id`** around the event's timestamp and read what actually fired.

---

## 🧯 11. Incident Response Lifecycle

```mermaid
flowchart LR
    P[Preparation] --> I[Identification] --> C[Containment] --> E[Eradication] --> R[Recovery] --> L[Lessons Learned]
```

| Phase | Best-practice answer pattern |
|---|---|
| **Containment** (first!) | Isolate the endpoint, suspend sessions, cut C2. Credential resets come *after*. |
| **Eradication** | Remove **every** artifact of the mechanism (registry entry **and** binary), after preserving evidence. Fix the **root cause** (e.g. password-only remote auth). |
| **Recovery** | Re-image from trusted media and restore from a **known-clean** backup before returning to production. |
| **Reporting** | Technical audience → mechanism + exact location + what it executes. Vague = wrong. |

> [!CAUTION]
> Rebooting a box with an auto-start backdoor **re-runs the backdoor**. Blocking one cloud IP or moving a port is not eradication.

---

## ⚠️ 12. Traps That Cost Points

| # | Trap | Fix |
|---|---|---|
| 1 | Default time range hides old data | Set *Last 2 years* / Absolute range |
| 2 | Wazuh ingest time ≠ host log time | Use the time inside `full_log` for "system time" |
| 3 | PCAP shows relative seconds | Switch to UTC date & time |
| 4 | Counting `net` + `net1` twice | Count each logical command once |
| 5 | Counting the same file written twice | Count **distinct** filenames |
| 6 | "Mozilla" ≠ browser | Break down by full User-Agent |
| 7 | Client limits ≠ server limits | Read server-side auth logs |
| 8 | Phrase query returns 0 | Tokenisation — use full token or wildcard |
| 9 | Alerts index is incomplete | Cross-check with archives / raw logs |
| 10 | Including the value name in a registry *key* path | Strip `\ImagePath`, `\Start`… |
| 11 | Mixing up the **victim's** browser/OS with the **attacker's** | Check which host and which direction |
| 12 | Answering from one source | Confirm with a second independent source |
| 13 | "Before compromise" questions | Find the first success time, then cut everything after it |
| 14 | "Exactly as it appears in the logs" | Copy literally — case, spaces, flags, extension |

---

<div align="center">

### ✅ Pre-submit checklist

**Right host?** · **Right time zone?** · **Right time window?** · **Distinct count?** · **Exact spelling?** · **Second source agrees?**

---

*Made for learning. Investigate methodically, document everything, and let the evidence decide.* 🕵️

</div>
