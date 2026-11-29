# 🛡️ Azure Sentinel Cloud SIEM: Live Honeypot Attack Map

I deployed **Microsoft Sentinel** to monitor a deliberately exposed Windows honeypot VM in Azure. Over about 38 hours it recorded **43,864 real-world brute-force attempts from 85 IPs in 25 countries**. I enriched every attacker IP with geolocation, mapped the attacks on a live world map, and automated detection, incident enrichment and triage.

![Attack map in Microsoft Sentinel](screenshots/08-attack-map.png)

## What I did
- **Exposed a honeypot VM** (NSG open to all inbound traffic, host firewall disabled) and ingested Windows Security events (failed logons, Event ID 4625) into a **Log Analytics workspace**, using the **Azure Monitor Agent** and a **Data Collection Rule**.
- **Enriched attacker IPs with geolocation** using the native KQL function `geo_info_from_ip_address()`, and built **KQL hunting queries** and a **world attack-map workbook**.
- **Created an analytics rule** for brute force (MITRE ATT&CK **T1110**) with entity mapping (IP, Host), custom details and alert grouping. The grouping turned up to 38 alerts from one attacker into a single incident.
- **Automated incident response** with a **Logic Apps playbook**. On each new incident it looks up every IP entity (ISP, ASN, VPN/hosting flags), comments the results on the incident, and tags it. An automation rule triggers it, and the playbook's managed identity has **least-privilege** RBAC (Sentinel Responder only).
- **Investigated and closed an incident** like a SOC analyst: KQL pivot on the attacker IP, compromise check, triage note, classification.

## Tech stack
Azure · Microsoft Sentinel (Defender portal) · KQL · Log Analytics · Azure Monitor Agent / DCR · Logic Apps · Azure RBAC / managed identities · ARM templates · Azure CLI · PowerShell

## Architecture
```mermaid
flowchart LR
    A[🌍 Internet attackers] -->|RDP / SMB brute force| VM[Windows Server 2022 honeypot<br/>NSG: allow all · FW off<br/>Sweden Central]
    VM -->|Security events<br/>Azure Monitor Agent + DCR| LAW[(Log Analytics workspace<br/>Switzerland North)]
    LAW --> S[Microsoft Sentinel<br/>in Microsoft Defender portal]
    S --> W[Workbook<br/>world attack map]
    S --> R[Analytics rule<br/>T1110 brute force]
    R --> I[Incidents / cases]
    I -->|Automation rule| P[Logic App playbook]
    P -->|ip-api.com lookup| P
    P -->|comment + tags| I
    I --> T[Analyst triage<br/>KQL pivot · verdict · close]
```

## Results
*Observation window: 26 Nov 2026 01:49 to 27 Nov 2026 15:53 CET (≈38 hours)*

![Attack origins](screenshots/attack-origins-map.png)

| Metric | Value |
|---|---|
| Failed logon attempts | **43,864** |
| Unique attacker IPs | **85** |
| Countries of origin | **25** |
| Top source countries | Indonesia (15,802) · Kazakhstan (11,855) · Brazil (5,458) · UAE (4,623) · Russia (2,919) |
| Most-guessed username | `administrator`: 10,552 attempts, tried by 78 of the 85 IPs |
| Time to first attack after logging went live | ≈1 hour |
| Peak attack rate | ≈190 attempts/second (11,855 attempts in 62 seconds from one IP) |
| Incidents auto-enriched by the playbook | 5 runs succeeded |
| **Successful logons by attackers** | **0** |

![Attacks by country](screenshots/attacks-by-country.png)

Full per-IP table, country breakdown and username list: [`results/top-attackers.md`](results/top-attackers.md)

## Key findings
1. **Discovered almost immediately.** The first failed logon arrived about an hour after log collection started. Over the whole window it averaged more than 1,100 attempts per hour. Internet-wide scanners continuously sweep cloud IP ranges for open RDP and SMB.
2. **A few heavy hitters, a long tail of probes.** The top 5 IPs made **93%** of all attempts. Meanwhile **69 of the 85 IPs (81%) made fewer than 10 attempts each**.
3. **Three distinct attack styles:**
   - **Blitz:** Kazakhstan `185.136.15.6` sent 11,855 attempts in **62 seconds**, and Russia `77.91.71.9` sent 2,917 in **15 seconds**. That's fully automated tooling at about 190 attempts/second.
   - **Sustained:** Indonesia `182.253.168.82` sent 15,802 attempts over about 5.6 hours.
   - **Low and slow:** Brazil and the UAE kept going for the **entire 26-hour window** at about 3 attempts per minute, which stays under simple rate limits.
4. **Distributed spraying evades per-IP thresholds (detection gap found).** Several low-volume IPs came from the **same /24 networks**: 6 IPs in one US /24 and 4 IPs in one Vietnamese /24. Each IP stayed under my rule's threshold of 10 per hour. I wrote [`kql/08-subnet-spray-detection.kql`](kql/08-subnet-spray-detection.kql) to aggregate by subnet and close that gap.
5. **Dictionary attacks against defaults.** `administrator` was tried by **78 of 85 IPs**. Other wordlist entries:
   - common names: `user`, `admin`, `defaultaccount`, `guest`
   - device and vendor names: `hp`, `pc`
   - Spanish-language accounts: `administrador`, `usuario`, `invitado`, `cuentas`, and healthcare-sounding names (`hemodialisis`, `trasnfusion2`), which suggests a wordlist harvested from Spanish-language environments
   - odd tokens like `\\`, `for`, `de` that look like a misconfigured attack tool splitting a phrase into usernames
6. **Attackers know cloud defaults.** One IP (Portsmouth, UK) tried **`azureuser`**, the Azure portal's default VM admin name and the name this lab used. It failed only because of the strong password. **Lesson:** never keep default admin names. Use a unique name plus a strong password, or better, don't expose RDP at all.
7. **Enrichment sources disagree.** The playbook said one attacker IP was in Bulgaria with `hosting=false`, but its ASN (AS201814, MEVSPACE sp. z o.o.) appears to be a server-hosting provider. **Lesson:** cross-check enrichment, for example with AbuseIPDB or VirusTotal, before drawing conclusions.

## Detection & response
| Component | Logic | Details |
|---|---|---|
| Analytics rule: *Honeypot – RDP/SMB brute force from single IP* | ≥10 × 4625 from one IP per host in 1 h, runs every 10 min | Medium · MITRE T1110 · entities IP and Host · custom details Country and FailedAttempts · alerts grouped by IP (5 h) |
| Playbook: *Honeypot-Enrich-Incident* (Logic App) | Incident trigger → get IP entities → ip-api lookup → comment → tag | Managed identity with **Microsoft Sentinel Responder** only (least privilege) |
| Automation rule | When incident is created → run playbook | Standard (workspace) rule |
| Hunting: subnet spray (`kql/08`) | ≥3 distinct IPs from one /24 with failed logons | Closes the per-IP threshold gap found in finding 4 |

**Incident walkthrough (case 7):** 27 alerts from `94.26.68.54` were grouped into one incident. The playbook auto-commented the ISP and ASN. A KQL pivot showed 290 failed logons over about 5 hours against `hp`, `admin`, `administrator`, `user`, `pc`, and no 4624. I classified it as **True Positive → Malicious User Activity**, added a triage note with production recommendations, and closed it.

| | |
|---|---|
| ![](screenshots/13-incident.png) Incident with grouped alerts and graph | ![](screenshots/13b-playbook-comment.png) Automated playbook enrichment |
| ![](screenshots/14-ip-investigation.png) KQL pivot on the attacker IP | ![](screenshots/16-incident-closed.png) Triage note and closure |

## Real-world problems I solved
- **Free-trial region restrictions:** VM sizes in Switzerland North returned `NotAvailableForSubscription`. I deployed the VM in Sweden Central and kept the workspace in Switzerland North. The agent ships logs across regions without issue.
- **Sentinel's move into the Defender portal:** new workspaces are auto-onboarded to the Defender portal (the Azure-portal experience retires after 31 March 2027). Incidents are now called **cases**, workbooks and analytics rules sit under new menus, and the default case queue filter (*priority score 15–100*) **hid my low-priority incidents** until I removed it.
- **Automation rule limitation:** the new "Enhanced" automation rules for cases didn't list classic Sentinel-incident Logic App playbooks. I created a **standard automation rule through the Sentinel REST API with Azure CLI** (`az rest`).
- **Playbook debugging:** two runs failed with HTTP 400. The error body said *"incident ARM ID missing"*: they had been started manually without an incident payload. All incident-triggered runs succeeded. Sentinel playbooks must be triggered by an incident, through an automation rule or *Run playbook* from the incident.

## Repository layout
```
├── docs/LAB-GUIDE.md                 # full step-by-step build guide
├── results/top-attackers.md          # all 85 IPs, countries, usernames, sign-off
├── kql/                              # hunting, dashboard & detection queries (01–08)
├── analytics-rules/honeypot-rules.json        # ARM: scheduled analytics rules
├── playbooks/honeypot-enrich-incident.json    # ARM: Logic App playbook
├── workbooks/attack-map.json                  # Sentinel workbook (map)
├── scripts/
│   ├── deploy.sh                     # one-shot deployment (Azure Cloud Shell)
│   ├── dcr-security-logons.json      # Data Collection Rule body
│   ├── simulate-attack.ps1           # self-test: generate failed logons
│   └── cleanup.sh                    # tear everything down
└── screenshots/
```

## Reproduce it
```bash
# Azure Cloud Shell (Bash)
git clone https://github.com/GilbertUzege/azure-sentinel-honeypot-siem.git
cd azure-sentinel-honeypot-siem
bash scripts/deploy.sh        # then follow docs/LAB-GUIDE.md from Step 6
bash scripts/cleanup.sh       # when finished
```

## Build screenshots
| Step | Screenshot |
|---|---|
| Sentinel enabled | ![](screenshots/01-sentinel-enabled.png) |
| NSG open to all inbound | ![](screenshots/02-nsg-open.png) |
| Windows Firewall disabled | ![](screenshots/03-firewall-off.png) |
| Data connector + DCR (AMA) | ![](screenshots/04-data-connector.png) |
| First query: failed logons | ![](screenshots/05-raw-events.png) |
| Geo-enriched attacker IPs | ![](screenshots/06-geo-enriched.png) |
| Most-guessed usernames | ![](screenshots/07-usernames.png) |
| Analytics rule | ![](screenshots/09-analytics-rules.png) |
| Playbook (Logic App) | ![](screenshots/10-playbook-designer.png) |
| Least-privilege role assignments | ![](screenshots/10b-playbook-permissions.png) |
| Automation rule | ![](screenshots/11-automation-rule.png) |
| Playbook run history | ![](screenshots/12-playbook-runs.png) |
| Playbook error investigation | ![](screenshots/12c-playbook-error.png) |
| Compromise check: no successful logons | ![](screenshots/15-no-compromise.png) |

## What I learned
- **Modern data onboarding:** Azure Monitor Agent with Data Collection Rules instead of the retired Log Analytics agent (MMA).
- **Efficient KQL:** aggregate first, then enrich. `geo_info_from_ip_address()` removes the need for a third-party geolocation API key.
- **Detection engineering trade-offs:** a per-IP threshold catches loud attackers but misses distributed spraying, so layer per-IP rules with subnet- and account-based logic.
- **SOAR fundamentals:** managed identities, least-privilege roles, automation rules, and reading Logic App run history to debug failures.
- **SOC workflow:** triage, pivoting, verdicts (true, benign and false positive), and documenting a case.
- **Staying current:** the Sentinel-to-Defender portal migration changed names, menus and automation options mid-lab, and I adapted.

## ⚠️ Disclaimer
This honeypot was deliberately exposed in an isolated lab subscription. It held no data or credentials of value, and I deleted all resources after the observation window. Don't repeat this on production or shared subscriptions.
