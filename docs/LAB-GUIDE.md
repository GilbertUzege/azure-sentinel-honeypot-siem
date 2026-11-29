# Lab Guide: Azure Sentinel Cloud SIEM with a Live Honeypot

Do the steps in order. Each step lists the screenshot to take for the portfolio (📸). Save them in `/screenshots` using the file names shown.

**Time:** about 1.5 hours of hands-on work, then **24 hours of waiting** while attack data comes in. Then about 1 hour of analysis.
**Cost:** a B2s VM plus small log ingestion. With Azure free-trial credit this is usually only a few francs/dollars. **Delete everything at the end (Step 10).**

> **Two ways to build it**
> - **Fast path:** run `scripts/deploy.sh` in Azure Cloud Shell. It does Steps 1–8 automatically. Then go to Step 6 to verify, and do Steps 7 (workbook) and 9 onward.
> - **Learning path (recommended for interviews):** click through Steps 1–8 in the portal so you can explain every piece. You can use the script later to redeploy.

> **Portal note (2026):** Microsoft Sentinel is moving into the **Microsoft Defender portal** (security.microsoft.com). The Azure-portal experience is retired after **31 March 2027**. Both portals work today. The steps below use the Azure portal and give the Defender-portal location where it differs. Mention this in interviews: it shows you're current.

> **Modernised vs. the classic version of this lab:** older tutorials use the retired Log Analytics agent (MMA), a PowerShell script that scrapes Event Viewer, and a paid geolocation API key. This build uses the **Azure Monitor Agent + Data Collection Rule** and the native KQL function **`geo_info_from_ip_address()`**, with no API key. That is how it's done in production now.

> **Notes from the real build (Nov 2026). Read these before you start:**
> - **VM region:** free-trial subscriptions may get `NotAvailableForSubscription` for VM sizes in smaller regions like Switzerland North. Put the VM in a large region (Sweden Central worked, with `Standard_B2s_v2`). The workspace can stay in another region.
> - **RDP login:** type the username as `.\azureuser` (or `honeypot-vm\azureuser`). Otherwise Windows prefixes your own PC's name.
> - **Defender portal:** new Sentinel workspaces are redirected to security.microsoft.com. Logs = *Advanced hunting*, incidents = *Cases*, and Workbooks, Analytics and Automation are easiest to find with the menu search (*Find Defender solutions*).
> - **Empty Cases list:** remove the default *Priority score 15–100* filter. Honeypot incidents score low.
> - **Automation rule:** the new *Enhanced* rules don't list classic Logic App playbooks. Create a *Standard* rule, or use the `az rest` command in `scripts/deploy.sh` (step 7/7).
> - **Testing the playbook:** don't click **Run** on the Logic App. That has no incident payload and fails with *"incident ARM ID missing"*. Run it from an incident instead.
> - **Use a non-default admin username.** Attackers tried `azureuser` within hours.

---

## Step 0 – Prerequisites
- An Azure subscription (free trial is fine): https://azure.microsoft.com/free
- A role on the subscription of **Owner**, or **Contributor + User Access Administrator** (role assignments are needed for the playbook).
- Pick one region and use it everywhere. These docs use **Switzerland North**.

## Step 1 – Resource group and Log Analytics workspace
1. Portal → **Resource groups** → Create → `rg-sentinel-honeypot`, region Switzerland North.
2. Portal → **Log Analytics workspaces** → Create → same RG, name `law-honeypot`, same region.

## Step 2 – Enable Microsoft Sentinel
1. Portal → **Microsoft Sentinel** → **Create** → select `law-honeypot` → **Add**.
2. (Optional) In the Defender portal, connect the workspace under **System → Settings → Microsoft Sentinel**.

📸 `01-sentinel-enabled.png`: the Sentinel overview page.

## Step 3 – Deploy the honeypot VM
1. Portal → **Virtual machines** → Create:
   - RG `rg-sentinel-honeypot`, name `honeypot-vm`, region Switzerland North
   - Image **Windows Server 2022 Datacenter** (or Windows 10/11 Pro), size **Standard_B2s**
   - Username: something **non-obvious** (not `admin`). Password: long and unique. **You never use this password anywhere else.**
   - Inbound ports: allow RDP (3389) for now
2. **Networking tab** → NIC network security group: **Advanced** → create new NSG `honeypot-vm-nsg`.
3. Create the VM. When it's deployed, open **honeypot-vm-nsg → Inbound security rules → Add**:
   - Source `Any`, Source ports `*`, Destination `Any`, Service `Custom`, Ports `*`, Protocol `Any`, Action **Allow**, Priority **100**, Name `ALLOW-ALL-INBOUND-HONEYPOT`.

📸 `02-nsg-open.png`: the NSG rule list showing the allow-all rule.

## Step 4 – Disable the VM's Windows Firewall
1. RDP into the VM using its public IP.
2. Run `wf.msc` → **Windows Defender Firewall Properties** → set Firewall state **Off** on the **Domain**, **Private** and **Public** tabs → OK.
3. From your own PC, `ping <public-ip>`. It should reply now, which means the VM can be discovered.
4. Log off. Do not browse or sign into anything on this VM.

📸 `03-firewall-off.png`

## Step 5 – Ingest Security events (AMA + Data Collection Rule)
1. Sentinel → **Content management → Content hub** → search **Windows Security Events** → **Install**.
2. Sentinel → **Configuration → Data connectors** → **Windows Security Events via AMA** → **Open connector page** → **Create data collection rule**:
   - Name `dcr-honeypot-security-logons`, RG `rg-sentinel-honeypot`
   - Resources: tick `honeypot-vm` (this installs the Azure Monitor Agent)
   - Collect: **Custom** → XPath `Security!*[System[(EventID=4624 or EventID=4625)]]`
     (or choose **All Security Events** if you want more data to hunt in later)
3. Create it. The connector turns **Connected** after the first events arrive (5–20 min).

📸 `04-data-connector.png`: the connector showing Connected, plus the DCR.

## Step 6 – Verify ingestion and enrich with geolocation
Sentinel → **General → Logs** (Defender portal: **Investigation & response → Hunting → Advanced hunting**). Run:

1. `kql/01-failed-rdp-logons.kql`: raw 4625 events. If it's empty after 30 min, run `scripts/simulate-attack.ps1` from your PC against the public IP to test the pipeline.
2. `kql/02-geo-enrichment.kql`: attacker IPs with country, city, latitude and longitude.
3. `kql/03`, `05`, `06`: by country, most-guessed usernames, timeline.

> **Interview point:** explain why the query **summarizes before enriching**: you call the geo function once per unique IP, not once per event.

📸 `05-raw-events.png`, `06-geo-enriched.png`, `07-usernames.png`

## Step 7 – Build the attack-map workbook
1. Sentinel → **Threat management → Workbooks** → **Add workbook** → **Edit** → **Advanced Editor** (`</>`).
2. Delete the contents, paste all of `workbooks/attack-map.json` → **Apply** → **Done editing** → **Save** as `Honeypot Attack Map`.
3. Choose the workspace and time range at the top. You get a world heat map plus country, username and IP panels.

📸 `08-attack-map.png` ⭐ This is your portfolio's hero image. Take it after about 24 hours of data.

## Step 8 – Analytics rules, playbook and automation
**a) Analytics rules.** Portal search → **Deploy a custom template** → **Build your own template** → paste `analytics-rules/honeypot-rules.json` → RG `rg-sentinel-honeypot`, workspaceName `law-honeypot` → Create.
You can also build them by hand under Sentinel → **Analytics → Create → Scheduled query rule**, using the queries in the template. This creates:
- **Honeypot – RDP/SMB brute force from single IP** (Medium, T1110): 10 or more failures from one IP in 1 hour, runs every 10 min, entity mapping IP + Host, grouped by IP.
- **Honeypot – Successful logon after brute force** (High, T1110 → T1078).

**b) Playbook.** Deploy a custom template again → paste `playbooks/honeypot-enrich-incident.json` → Create. This Logic App:
- triggers on incident creation
- looks up every IP entity on ip-api.com (ISP, ASN, VPN/hosting flags)
- writes the result as an **incident comment** and tags the incident `honeypot`, `auto-enriched`

**c) Permissions.**
- Logic App `Honeypot-Enrich-Incident` → **Identity** → System assigned → **Azure role assignments** → add **Microsoft Sentinel Responder** on the RG.
- Sentinel → **Settings → Settings tab → Playbook permissions** → **Configure permissions** → tick `rg-sentinel-honeypot`.

**d) Automation rule.** Sentinel → **Configuration → Automation → Create → Automation rule** → Trigger *When incident is created* → Action *Run playbook* → `Honeypot-Enrich-Incident` → Apply.

**e) (Optional) Email alert.** Open the Logic App designer → add an **Office 365 Outlook / Outlook.com → Send an email (V2)** action after *Update incident* with incident title, severity and IPs.

📸 `09-analytics-rules.png`, `10-playbook-designer.png`, `11-automation-rule.png`

## Step 9 – Investigate an incident (do this like a SOC analyst)
After a few hours, Sentinel → **Incidents** will have brute-force incidents.
1. Open one. Check that the **comment** from the playbook is there (ISP/ASN/VPN), plus the tags.
2. Click **Investigate** to open the graph of IP → Host → Alert.
3. Fill in a triage note in the incident (Activity log → comment): source, volume, accounts tried, verdict (*True positive – benign: expected honeypot activity*), action taken.
4. Run `kql/07-success-after-bruteforce.kql`. It should return **nothing**. Say so: your strong password held.
5. Close the incident with a classification.

📸 `12-incident.png`, `13-playbook-comment.png`, `14-investigation-graph.png`

Then fill in the **Results** table in `README.md` with your real numbers from `kql/02`, `03` and `05`.

## Step 10 – Clean up (do not skip)
Export anything you need first (Logs → Export → CSV is fine for your own notes, but **don't commit raw CSVs**: they contain your own IP from RDP sessions).
- Portal → Resource groups → `rg-sentinel-honeypot` → **Delete resource group**, or
- Cloud Shell: `bash scripts/cleanup.sh`

---

## Troubleshooting
| Symptom | Fix |
|---|---|
| `SecurityEvent` table doesn't exist | The DCR isn't associated or the agent isn't running. Check VM → Extensions (`AzureMonitorWindowsAgent` = Provisioning succeeded) and DCR → Resources. |
| No 4625 events after 1 hour | Check the NSG allow-all rule (priority 100) and that the Windows Firewall is off. Run `simulate-attack.ps1` to test. |
| `IpAddress` is `-` | Local or console logons. They're filtered out on purpose. |
| Playbook doesn't run | Missing *Playbook permissions* on the RG, or the Logic App identity lacks *Sentinel Responder*. Check Logic App → Run history. |
| ip-api returns `fail` | Private or reserved IP, or rate limit (45 req/min on the free tier). Normal for a lab. |
| Map is empty | Time range is too short, or `geo_info_from_ip_address()` returned no coordinates for those IPs. Widen to 24h. |
