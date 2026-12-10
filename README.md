# Automated Threat Intelligence & SIEM SOC Lab (Wazuh + VirusTotal)

A hands-on Blue Team / SOC engineering lab implementing centralized SIEM monitoring, real-time File Integrity Monitoring (FIM), host anomaly detection, SSH brute-force detection, and automated Threat Intelligence (VirusTotal API v3) IP enrichment using **Wazuh v4.7.5** across a multi-VM VirtualBox environment.

---

## Table of Contents

1. [Lab Objectives](#lab-objectives)
2. [Architecture & Infrastructure](#architecture--infrastructure)
3. [Repository Structure](#repository-structure)
4. [Wazuh Configuration & Custom VirusTotal Integration](#wazuh-configuration--custom-virustotal-integration)
5. [Attack Simulation, Telemetry & Detection Analysis](#attack-simulation-telemetry--detection-analysis)
   - [Phase 1 — Agent Onboarding & Baseline Telemetry](#phase-1--agent-onboarding--baseline-telemetry)
   - [Phase 2 — Real-Time File Integrity Monitoring (FIM)](#phase-2--real-time-file-integrity-monitoring-fim)
   - [Phase 3 — Rootcheck Anomaly Detection & False-Positive Triage](#phase-3--rootcheck-anomaly-detection--false-positive-triage)
   - [Phase 4 — SSH Brute Force Simulation & Correlation (MITRE T1110)](#phase-4--ssh-brute-force-simulation--correlation-mitre-t1110)
   - [Phase 5 — Automated VirusTotal IP Enrichment & Alerting](#phase-5--automated-virustotal-ip-enrichment--alerting)
6. [Alert Summary (Oct 19, 2026 Session)](#alert-summary-oct-19-2026-session)
7. [Engineering Findings & Hardening Recommendations](#engineering-findings--hardening-recommendations)

---

## Lab Objectives

- Deploy and verify a **Wazuh Manager (`v4.7.5`)** and **Wazuh Agent** on Ubuntu 24.04.4 LTS over an isolated Host-Only lab network.
- Configure **real-time File Integrity Monitoring (Syscheck)** on critical Linux directories (`/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`, `/var/www/html`).
- Execute and validate **Rootcheck** host-based anomaly scans, including analyst triage of a realistic false positive.
- Simulate a multi-wave **SSH Brute Force attack** from Kali Linux using **Hydra v9.6** and trace raw `/var/log/auth.log` events through Wazuh decoder/rule correlation (`5760` → `5758` / `2502` → `5763`).
- Build and integrate a custom Python **`wazuh-integratord` script (`custom-virustotal.py`)** that extracts source IPs from SSH alerts, skips RFC1918/private addresses to conserve API quota, queries **VirusTotal API v3** for public IPs, and surfaces high-severity enrichment alerts (`Rule 87105`) in the Wazuh Dashboard.

---

## Architecture & Infrastructure

| VM Name | Role | OS / Platform | Specs | Host-Only IP | NAT IP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wazuh-manager` | SIEM Manager, Indexer, Dashboard & Integrator (`SOC101-ubuntu`) | Ubuntu 24.04.4 LTS (Wazuh `v4.7.5`, rev `40720`) | 4 vCPU, 8 GB RAM | `192.168.56.101` | `10.0.3.15` |
| `target-server` | Monitored Endpoint (Wazuh Agent ID `001`) | Ubuntu 24.04.4 LTS (Wazuh Agent `v4.7.5`) | 2 vCPU, 8 GB RAM | `192.168.56.103` | `10.0.3.15` |
| `SOC101-KaliLinux` | Adversary Emulation / Attacker (`kali`) | Kali GNU/Linux Rolling (Hydra `v9.6`) | 6 vCPU, 8 GB RAM | `192.168.56.102` | — |

### Detection & Enrichment Pipeline

```mermaid
flowchart LR
    A["SOC101-KaliLinux<br/>192.168.56.102<br/>Hydra v9.6 (SSH)"] -->|"Port 22 Brute Force"| B["target-server (Agent 001)<br/>192.168.56.103<br/>/var/log/auth.log · Syscheck · Rootcheck"]
    B -->|"TCP 1514 (AES)"| C["wazuh-manager<br/>192.168.56.101<br/>wazuh-analysisd (Rules 510, 550, 554, 5760, 5763)"]
    C -->|"Trigger on Rules 5710, 5711, 5712, 5716, 5720, 5760, 5763"| D["wazuh-integratord<br/>scripts/custom-virustotal.py"]
    D -->|"Private / Loopback IP"| E["virustotal.log<br/>status: SKIPPED"]
    D -->|"Public IP -> API v3"| F["VirusTotal API<br/>/api/v3/ip_addresses/{ip}"]
    F -->|"Verdict + Stats"| G["virustotal.log & Wazuh Rule 87105<br/>Wazuh Dashboard"]
```

> **Environment Note:** Both `wazuh-manager` and `target-server` share the OS hostname `SOC101-ubuntu` from the base Ubuntu image, so raw `/var/log/auth.log` lines display `SOC101-ubuntu` as the syslog host. Wazuh disambiguates endpoints using `agent.id` (`001`), `agent.name` (`target-server`), and `agent.ip` (`192.168.56.103`).

---

## Repository Structure

```text
02-wazuh-automated-threat-intel-soc-lab/
├── README.md                                  # Full lab report & technical analysis
├── configs/
│   ├── wazuh-manager-ossec.conf               # Sanitized /var/ossec/etc/ossec.conf from wazuh-manager
│   ├── wazuh-agent-ossec.conf                 # /var/ossec/etc/ossec.conf from target-server (Agent 001)
│   └── local_rules.xml                        # /var/ossec/etc/rules/local_rules.xml from wazuh-manager
├── scripts/
│   └── custom-virustotal.py                   # Custom Wazuh-VirusTotal IP enrichment script (sanitized)
├── logs/
│   ├── auth-bruteforce-sample.log             # Raw /var/log/auth.log excerpt from target-server
│   ├── virustotal-integration-sample.jsonl    # /var/ossec/logs/integrations/virustotal.log excerpts
│   └── wazuh-alerts-sample.jsonl              # /var/ossec/logs/alerts/2026/Oct/ossec-alerts-19.json samples
└── assets/                                    # 12 dashboard & terminal verification screenshots
```

---

## Wazuh Configuration & Custom VirusTotal Integration

### 1. Manager Integration Block (`configs/wazuh-manager-ossec.conf`)

In `/var/ossec/etc/ossec.conf` on `wazuh-manager`, `wazuh-integratord` is configured to invoke `custom-virustotal.py` whenever SSH authentication or brute-force rules fire:

```xml
<integration>
  <name>custom-virustotal.py</name>
  <hook_url>https://www.virustotal.com/api/v3/ip_addresses/</hook_url>
  <api_key>YOUR_VIRUSTOTAL_API_KEY</api_key>
  <rule_id>5710,5711,5712,5716,5720,5760,5763</rule_id>
  <alert_format>json</alert_format>
</integration>
```

### 2. Target Agent Monitoring (`configs/wazuh-agent-ossec.conf`)

On `target-server` (`192.168.56.103`), the Wazuh agent connects to `192.168.56.101:1514/tcp` with AES encryption and enables:
- **Rootcheck** (`<frequency>300</frequency>` — 5-minute scan interval for lab testing) checking files, trojans (`rootkit_trojans.txt`), devices, processes, ports, and interfaces.
- **Syscheck (FIM)** with `<directories realtime="yes">/etc,/usr/bin,/usr/sbin</directories>`, `/bin,/sbin,/boot`, and `/var/www/html`.
- **Log Collection** on `/var/log/auth.log`, `/var/log/syslog`, `/var/log/dpkg.log`, `/var/log/kern.log`, `/var/ossec/logs/active-responses.log`, and Apache logs.

### 3. Custom Enrichment Script (`scripts/custom-virustotal.py`)

Deployed in `/var/ossec/integrations/custom-virustotal.py` (`root:wazuh`, `0750`), the script performs:
1. **Alert Parsing & IP Extraction**: Reads the temporary JSON alert file passed by `wazuh-integratord` (`sys.argv[1]`) and extracts `data.srcip` or `data.src_ip` (with a regex fallback across the serialized alert).
2. **RFC1918 / Non-Routable Filtering**: Uses Python's `ipaddress` module (`is_public_ip()`) to skip private, loopback, link-local, and multicast addresses. Skipped events are audited to `/var/ossec/logs/integrations/virustotal.log` with `"status": "SKIPPED"` so VirusTotal free-tier API quota is never wasted on internal lab traffic.
3. **VirusTotal API v3 Lookup**: Queries `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}` and extracts `last_analysis_stats` (`malicious`, `suspicious`, `harmless`).
4. **Severity Verdict Mapping**:
   - `malicious > 0` → `verdict: "MALICIOUS"`, `level: 12`
   - `suspicious > 0` → `verdict: "SUSPICIOUS"`, `level: 8`
   - Otherwise → `verdict: "CLEAN"`, `level: 3`

---

## Attack Simulation, Telemetry & Detection Analysis

### Phase 1 — Agent Onboarding & Baseline Telemetry

Agent `001` (`target-server`, `192.168.56.103`, Ubuntu `24.04.4 LTS`, Wazuh `v4.7.5`) registered cleanly and maintained `active` status with 100% agent coverage. Baseline MITRE ATT&CK, PCI DSS compliance, and Syscheck panels confirmed live ingestion from the endpoint.

![Wazuh Agent Active](assets/01-wazuh-agent-active.png)
![Wazuh MITRE, Compliance & FIM Overview](assets/02-wazuh-mitre-compliance-fim.png)

---

### Phase 2 — Real-Time File Integrity Monitoring (FIM)

To validate real-time Syscheck alerting on critical system directories (`/etc` and `/usr/bin`), a file-drop simulation was executed at `14:33:02`–`14:33:23+0700` on `target-server`:

```bash
for i in {1..10}; do
    sudo touch /etc/malicious_file_$i.conf
    sudo echo "suspicious content $i" >> /etc/malicious_file_$i.conf
    sleep 2
done
sudo touch /usr/bin/suspicious_binary
sudo chmod +x /usr/bin/suspicious_binary
```

> **Observed Execution Detail:** Because output redirection (`>>`) is evaluated by the non-root shell before `sudo`, `echo` returned `Permission denied`, while `sudo touch` created 10 zero-byte files in `/etc` and `/usr/bin/suspicious_binary` (`SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).

![FIM Simulation Command](assets/03-fim-simulation-command.png)

**Detection Result (`ossec-alerts-19.json`):**
- **11x Rule `554`** (Level 5 — `File added to the system.`, `mode: realtime`, PCI DSS `11.5`, NIST `SI.7`) for `/etc/malicious_file_1.conf` through `10.conf` (`14:33:02.947`–`14:33:21.246+0700`) and `/usr/bin/suspicious_binary` (`14:33:23.294+0700`).
- **1x Rule `550`** (Level 7 — `Integrity checksum changed.`, MITRE `T1565.001` Stored Data Manipulation) at `14:33:23.328+0700` when `chmod +x` modified `/usr/bin/suspicious_binary` permissions from `rw-r--r--` to `rwxr-xr-x`.

---

### Phase 3 — Rootcheck Anomaly Detection & False-Positive Triage

During the session, **Rule `510`** (`Host-based anomaly detection event (rootcheck)`, Level 7, PCI DSS `10.6.1`, GDPR `IV_35.7.d`) fired **64 times** across `SOC101-ubuntu` and `target-server` (`14:03:05`–`17:16:18+0700`), reporting:

```text
Trojaned version of file '/bin/diff' detected. Signature used: 'bash|^/bin/sh|file\.h|proc\.h|/dev/[^n]|^/bin/.*sh' (Generic).
```

![Wazuh Rootcheck Trojan Alert](assets/04-wazuh-rootcheck-trojan-alert.png)

**SOC Analyst Triage (False Positive Confirmed):**
- Inspection on `target-server` confirmed `/bin` is a symlink to `/usr/bin`, explaining why every scan flagged both `/bin/diff` (32 alerts) and `/usr/bin/diff` (32 alerts).
- Both paths resolve to the standard 137,776-byte GNU `diff` binary (`-rwxr-xr-x 1 root root 137776 Aug 27 01:15 /usr/bin/diff`), which legitimately contains string literals matching Rootcheck's broad generic regex in `rootkit_trojans.txt`.
- **Verdict:** **Benign / False Positive** caused by generic string-matching signatures on Ubuntu 24.04 (`diffutils`).

---

### Phase 4 — SSH Brute Force Simulation & Correlation (MITRE T1110)

From `SOC101-KaliLinux` (`192.168.56.102`), **Hydra v9.6** targeted SSH (`192.168.56.103:22`) for account `ikaris88`:

```bash
hydra -l ikaris88 -P /tmp/wordlist_besar.txt -t 6 -V -I ssh://192.168.56.103
```

![Kali Hydra SSH Brute Force](assets/06-kali-hydra-ssh-bruteforce.png)
![Target Auth Log Failed SSH](assets/07-target-auth-log-failed-ssh.png)

**Cross-Source Telemetry Correlation (Exact Counts from `target-server` `/var/log/auth.log.1` & `wazuh-manager` `ossec-alerts-19.json`):**

| Attack Wave (UTC+7) | Raw `Failed password` Lines (`auth.log.1`) | Wazuh Rule `5763` Alert Timestamp | `firedtimes` |
| :--- | :---: | :--- | :---: |
| Wave 1 (`15:26`–`15:27`) | 54 (25 + 29) | `2026-10-19T15:26:51.480+0700` | 1 |
| Wave 2 (`15:32`–`15:33`) | 54 (25 + 29) | `2026-10-19T15:32:54.177+0700` | 7 |
| Wave 3 (`15:35`) | 48 | `2026-10-19T15:35:20.403+0700` | 13 |
| Wave 4 (`15:37`) | 45 | `2026-10-19T15:37:26.712+0700` | 19 |
| Wave 5 (`15:58`, 23-entry wordlist) | 23 | `2026-10-19T15:58:36.042+0700` | 24 |
| **Total** | **224** | **5 correlated Rule `5763` bursts** | — |

Across the 5 brute-force bursts, Wazuh generated:
- **218x Rule `5760`** (Level 5 — `sshd: authentication failed.`)
- **24x Rule `5758`** (Level 8 — `Maximum authentication attempts exceeded.`)
- **48x Rule `2502`** (Level 10 — `syslog: User missed the password more than one time`, MITRE `T1110`)
- **5x Rule `5763`** (Level 10 — `sshd: brute force trying to get access to the system. Authentication failed.`, `frequency="8" timeframe="120"`, MITRE `T1110` Credential Access)

![Wazuh Discover SSH Brute Force T1110](assets/05-wazuh-discover-ssh-bruteforce-t1110.png)
![Wazuh Alerts Log Rule 5763](assets/09-wazuh-alerts-log-rule-5763.png)
![Wazuh Security Events Rule 5763](assets/10-wazuh-security-events-rule-5763.png)

---

### Phase 5 — Automated VirusTotal IP Enrichment & Alerting

1. **Private IP Quota Protection (`virustotal.log`):**
   During the Hydra waves from `192.168.56.102`, `custom-virustotal.py` intercepted every alert, identified `192.168.56.102` as a private RFC1918 address, and skipped the API call (**420 skipped entries** for `192.168.56.102`, plus **20** for `192.168.56.101`):
   ```json
   {"timestamp": "2026-10-19T08:58:40.398262", "status": "SKIPPED", "reason": "IP private atau tidak ditemukan", "ip_found": "192.168.56.102"}
   ```

2. **Public Threat Intelligence Validation (`8.8.8.8` & `185.220.101.45`):**
   To verify live API enrichment end-to-end, simulated Rule `5763` alerts containing public IPs were processed:
   - **`8.8.8.8`** → Verdict **`CLEAN`** (`malicious: 0`, `suspicious: 0`, `harmless: 58`, rule level `3`).
   - **`185.220.101.45`** (known Tor exit node / malicious source) → Verdict **`MALICIOUS`** (`malicious: 16`, `suspicious: 3`, `harmless: 44`, rule level `12`) logged at `2026-10-19T08:50:47.065106Z` (`15:50:47+0700`).

![VirusTotal Integration Log](assets/08-virustotal-integration-log.png)

3. **SIEM High-Severity Alert (`Rule 87105`):**
   At `2026-10-19T15:53:23.789+0700`, Wazuh indexed the VirusTotal enrichment event under **Rule `87105`** (Level 12, `groups: ["virustotal"]`, PCI DSS `10.6.1`, `11.4`, GDPR `IV_35.7.d`), correlating alongside Rule `5763` events in **Security Events**:

![Security Events Rule 5763 and 87105](assets/11-wazuh-security-events-rule-5763-and-87105.png)
![VirusTotal Rule 87105 Detail](assets/12-wazuh-virustotal-rule-87105-detail.png)

---

## Alert Summary (Oct 19, 2026 Session)

Totals extracted directly from `/var/ossec/logs/alerts/2026/Oct/ossec-alerts-19.json` on `wazuh-manager`:

| Rule ID | Level | Count | Description | MITRE ATT&CK / Category |
| :---: | :---: | :---: | :--- | :--- |
| `87105` | 12 | 1 | VirusTotal malicious indicator alert (`185.220.101.45`) | Threat Intel Enrichment (`virustotal`) |
| `5763` | 10 | 5 | `sshd: brute force trying to get access to the system.` | `T1110` Brute Force (Credential Access) |
| `2502` | 10 | 48 | `syslog: User missed the password more than one time` | `T1110` Brute Force (Credential Access) |
| `5551` | 10 | 7 | `PAM: Multiple failed logins in a small period of time.` | Authentication Failures |
| `40111` | 10 | 9 | `Multiple authentication failures.` | Authentication Failures |
| `5758` | 8 | 24 | `Maximum authentication attempts exceeded.` | Authentication Failures |
| `510` | 7 | 64 | `Host-based anomaly detection event (rootcheck).` | Rootcheck (`/bin/diff`, `/usr/bin/diff` FP) |
| `550` | 7 | 12 | `Integrity checksum changed.` (incl. `/usr/bin/suspicious_binary`) | `T1565.001` Stored Data Manipulation |
| `553` | 7 | 32 | `File deleted.` | `T1070.004`, `T1485` (FIM) |
| `5760` | 5 | 218 | `sshd: authentication failed.` | `T1110.001` Password Guessing |
| `554` | 5 | 215 | `File added to the system.` (incl. 11 lab test files) | Syscheck FIM |

---

## Engineering Findings & Hardening Recommendations

1. **Add Custom Rules for IP-Enriched VirusTotal Events (`local_rules.xml`)**:
   Wazuh's default `0490-virustotal_rules.xml` Rule `87105` interpolates `$(virustotal.source.file)` and `$(virustotal.positives)`, which leaves blank placeholders (`VirusTotal: Alert -  -  engines detected this file`) when fed IP-enrichment JSON fields (`virustotal.ip`, `virustotal.malicious`) and maps to `T1203` (Client Execution). Adding a custom child rule under `87100` matching `<field name="virustotal.verdict">MALICIOUS</field>` provides clean alert descriptions and accurate `T1110` / `T1071` mapping.
2. **Avoid Hardcoding API Keys in Integration Scripts**:
   `wazuh-integratord` passes `<api_key>` from `ossec.conf` as `sys.argv[2]`. Updating `custom-virustotal.py` to consume `sys.argv[2]` eliminates duplicate secret storage inside the script file.
3. **Enable Automated Active Response for Confirmed Malicious External IPs**:
   Enable `<active-response>` (`firewall-drop` / `host-deny` with `<white_list>` for management subnets) triggered by Rule `87105` (or custom Rule `100100`) to automatically block external brute-force IPs flagged as malicious by VirusTotal.
4. **Separate VM Hostnames & Tune Rootcheck False Positives**:
   Assign distinct OS hostnames (`wazuh-manager` vs `target-server`) on cloned lab VMs for cleaner syslog attribution, and verify `/usr/bin/diff` integrity via `dpkg -V diffutils` before suppressing the Ubuntu 24.04 Rootcheck generic string false positive.
