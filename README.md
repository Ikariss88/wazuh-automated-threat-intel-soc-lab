# Automated Threat Intelligence & SIEM SOC Lab (Wazuh + VirusTotal)

I built a multi-VM Blue Team SOC lab running **Wazuh v4.7.5** and **VirusTotal API v3** on VirtualBox. The environment captures host integrity changes, rootcheck scans, and SSH brute-force attacks from Ubuntu `24.04.4 LTS` and Kali Linux, then enriches external attacker IPs through a custom Python integration.

## Table of Contents

1. [Lab Objectives](#lab-objectives)
2. [Architecture & Infrastructure](#architecture--infrastructure)
3. [Repository Structure](#repository-structure)
4. [Wazuh Configuration & Custom VirusTotal Integration](#wazuh-configuration--custom-virustotal-integration)
5. [Attack Simulation, Telemetry & Detection Analysis](#attack-simulation-telemetry--detection-analysis)
   - [Phase 1: Agent Onboarding & Baseline Telemetry](#phase-1-agent-onboarding--baseline-telemetry)
   - [Phase 2: File Integrity Monitoring (FIM)](#phase-2-file-integrity-monitoring-fim)
   - [Phase 3: Rootcheck Anomaly Detection & False-Positive Triage](#phase-3-rootcheck-anomaly-detection--false-positive-triage)
   - [Phase 4: SSH Brute Force Simulation & Correlation (MITRE T1110)](#phase-4-ssh-brute-force-simulation--correlation-mitre-t1110)
   - [Phase 5: Automated VirusTotal IP Enrichment & Alerting](#phase-5-automated-virustotal-ip-enrichment--alerting)
6. [Alert Summary (Oct 19, 2026 Session)](#alert-summary-oct-19-2026-session)
7. [Engineering Findings & Hardening Recommendations](#engineering-findings--hardening-recommendations)

---

## Lab Objectives

- Deploy **Wazuh Manager (`v4.7.5`)** and **Wazuh Agent** on Ubuntu `24.04.4 LTS` over an isolated Host-Only VirtualBox network.
- Configure **Syscheck File Integrity Monitoring (FIM)** with `realtime="yes"` across `/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`, and `/var/www/html`.
- Run **Rootcheck** host anomaly scans and triage a noisy Ubuntu `24.04` false positive.
- Launch a five-wave **SSH brute-force attack** from Kali Linux with **Hydra v9.6** and trace raw `/var/log/auth.log` lines through Wazuh correlation (`5760` -> `5758` / `2502` -> `5763`).
- Write a custom Python **`wazuh-integratord` script (`custom-virustotal.py`)** that extracts source IPs from SSH alerts, skips RFC1918 and loopback addresses to save API quota, queries **VirusTotal API v3** for public IPs, and logs high-severity alerts (`Rule 87105`) in the Wazuh Dashboard.

---

## Architecture & Infrastructure

| VM Name | Role | OS / Platform | Specs | Host-Only IP | NAT IP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wazuh-manager` | SIEM Manager, Indexer, Dashboard & Integrator (`SOC101-ubuntu`) | Ubuntu `24.04.4 LTS` (Wazuh `v4.7.5`, rev `40720`) | 4 vCPU, 8 GB RAM | `192.168.56.101` | `10.0.3.15` |
| `target-server` | Monitored Endpoint (Wazuh Agent ID `001`) | Ubuntu `24.04.4 LTS` (Wazuh Agent `v4.7.5`) | 2 vCPU, 8 GB RAM | `192.168.56.103` | `10.0.3.15` |
| `SOC101-KaliLinux` | Adversary Emulation (`kali`) | Kali GNU/Linux Rolling (Hydra `v9.6`) | 6 vCPU, 8 GB RAM | `192.168.56.102` | None |

### Detection & Enrichment Pipeline

![Wazuh SOC Telemetry & VirusTotal Enrichment Flow](./assets/telemetry_flow.png)

> **Environment Note:** Both `wazuh-manager` and `target-server` share the OS hostname `SOC101-ubuntu` from the base Ubuntu image, so raw `/var/log/auth.log` entries show `SOC101-ubuntu` as the syslog host. Wazuh separates the two endpoints using `agent.id` (`001`), `agent.name` (`target-server`), and `agent.ip` (`192.168.56.103`).

---

## Repository Structure

```text
02-wazuh-automated-threat-intel-soc-lab/
├── README.md                                  # Lab report & technical analysis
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
└── assets/                                    # Architecture diagram + 12 dashboard & terminal screenshots
```

---

## Wazuh Configuration & Custom VirusTotal Integration

### 1. Manager Integration Block ([wazuh-manager-ossec.conf](./configs/wazuh-manager-ossec.conf))

In `/var/ossec/etc/ossec.conf` on `wazuh-manager`, I configured `wazuh-integratord` to invoke `custom-virustotal.py` whenever SSH authentication or brute-force rules fire:

```xml
<integration>
  <name>custom-virustotal.py</name>
  <hook_url>https://www.virustotal.com/api/v3/ip_addresses/</hook_url>
  <api_key>YOUR_VIRUSTOTAL_API_KEY</api_key>
  <rule_id>5710,5711,5712,5716,5720,5760,5763</rule_id>
  <alert_format>json</alert_format>
</integration>
```

### 2. Target Agent Monitoring ([wazuh-agent-ossec.conf](./configs/wazuh-agent-ossec.conf))

On `target-server` (`192.168.56.103`), the Wazuh agent connects to `192.168.56.101:1514/tcp` with AES encryption and runs three collection modules:
- **Rootcheck** (`<frequency>300</frequency>`, 5-minute scan interval for lab testing) inspecting files, trojans (`rootkit_trojans.txt`), devices, processes, ports, and interfaces.
- **Syscheck (FIM)** watching `<directories realtime="yes">/etc,/usr/bin,/usr/sbin</directories>`, `/bin,/sbin,/boot`, and `/var/www/html`.
- **Log Collection** tailing `/var/log/auth.log`, `/var/log/syslog`, `/var/log/dpkg.log`, `/var/log/kern.log`, `/var/ossec/logs/active-responses.log`, and Apache logs.

### 3. Custom Enrichment Script ([custom-virustotal.py](./scripts/custom-virustotal.py))

I deployed the script to `/var/ossec/integrations/custom-virustotal.py` (`root:wazuh`, `0750`). When an alert triggers, the script executes four steps:
1. **Alert Parsing & IP Extraction**: Reads the temporary JSON alert file passed by `wazuh-integratord` (`sys.argv[1]`) and extracts `data.srcip` or `data.src_ip` (falling back to a regex search across the serialized alert).
2. **RFC1918 & Non-Routable Filtering**: Checks each address through Python's `ipaddress` module (`is_public_ip()`) to skip private, loopback, link-local, and multicast ranges. It writes skipped records to `/var/ossec/logs/integrations/virustotal.log` with `"status": "SKIPPED"` so internal lab traffic does not drain free-tier VirusTotal API quota.
3. **VirusTotal API v3 Lookup**: Sends `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}` and reads `last_analysis_stats` (`malicious`, `suspicious`, `harmless`).
4. **Severity Verdict Mapping**:
   - `malicious > 0` -> `verdict: "MALICIOUS"`, `level: 12`
   - `suspicious > 0` -> `verdict: "SUSPICIOUS"`, `level: 8`
   - Otherwise -> `verdict: "CLEAN"`, `level: 3`

---

## Attack Simulation, Telemetry & Detection Analysis

### Phase 1: Agent Onboarding & Baseline Telemetry

Agent `001` (`target-server`, `192.168.56.103`, Ubuntu `24.04.4 LTS`, Wazuh `v4.7.5`) registered and held `active` status with 100% agent coverage. The MITRE ATT&CK, PCI DSS compliance, and Syscheck panels confirmed live event ingestion from the host.

![Wazuh Agent Active](./assets/01-wazuh-agent-active.png)
![Wazuh MITRE, Compliance & FIM Overview](./assets/02-wazuh-mitre-compliance-fim.png)

---

### Phase 2: File Integrity Monitoring (FIM)

I ran a file-drop simulation from `14:33:02` to `14:33:23+0700` on `target-server` to test Syscheck `realtime="yes"` coverage on `/etc` and `/usr/bin`:

```bash
for i in {1..10}; do
    sudo touch /etc/malicious_file_$i.conf
    sudo echo "suspicious content $i" >> /etc/malicious_file_$i.conf
    sleep 2
done
sudo touch /usr/bin/suspicious_binary
sudo chmod +x /usr/bin/suspicious_binary
```

> **Observed Execution Detail:** Because Bash evaluates output redirection (`>>`) under the unprivileged shell before `sudo` runs, `echo` returned `Permission denied`. Meanwhile, `sudo touch` created 10 zero-byte files in `/etc` alongside `/usr/bin/suspicious_binary` (`SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).

![FIM Simulation Command](./assets/03-fim-simulation-command.png)

**Detection Result ([wazuh-alerts-sample.jsonl](./logs/wazuh-alerts-sample.jsonl) / `ossec-alerts-19.json`):**
- **11x Rule `554`** (Level 5: `File added to the system.`, `mode: realtime`, PCI DSS `11.5`, NIST `SI.7`) for `/etc/malicious_file_1.conf` through `10.conf` (`14:33:02.947` to `14:33:21.246+0700`) and `/usr/bin/suspicious_binary` (`14:33:23.294+0700`).
- **1x Rule `550`** (Level 7: `Integrity checksum changed.`, MITRE `T1565.001` Stored Data Manipulation) at `14:33:23.328+0700` when `chmod +x` changed `/usr/bin/suspicious_binary` permissions from `rw-r--r--` to `rwxr-xr-x`.

---

### Phase 3: Rootcheck Anomaly Detection & False-Positive Triage

During the session, **Rule `510`** (`Host-based anomaly detection event (rootcheck)`, Level 7, PCI DSS `10.6.1`, GDPR `IV_35.7.d`) fired **64 times** across `SOC101-ubuntu` and `target-server` (`14:03:05` to `17:16:18+0700`):

```text
Trojaned version of file '/bin/diff' detected. Signature used: 'bash|^/bin/sh|file\.h|proc\.h|/dev/[^n]|^/bin/.*sh' (Generic).
```

![Wazuh Rootcheck Trojan Alert](./assets/04-wazuh-rootcheck-trojan-alert.png)

**SOC Analyst Triage (False Positive Confirmed):**
- Checking `target-server` showed `/bin` is a symlink to `/usr/bin`, which explains why each scan flagged both `/bin/diff` (32 alerts) and `/usr/bin/diff` (32 alerts).
- Both paths point to the stock 137,776-byte GNU `diff` binary (`-rwxr-xr-x 1 root root 137776 Aug 27 01:15 /usr/bin/diff`), which contains normal string literals matching Rootcheck's broad generic regex in `rootkit_trojans.txt`.
- **Verdict:** **Benign / False Positive** from generic string-matching signatures on Ubuntu `24.04` (`diffutils`).

---

### Phase 4: SSH Brute Force Simulation & Correlation (MITRE T1110)

From `SOC101-KaliLinux` (`192.168.56.102`), I ran **Hydra v9.6** against SSH (`192.168.56.103:22`) targeting account `ikaris88`:

```bash
hydra -l ikaris88 -P /tmp/wordlist_besar.txt -t 6 -V -I ssh://192.168.56.103
```

![Kali Hydra SSH Brute Force](./assets/06-kali-hydra-ssh-bruteforce.png)
![Target Auth Log Failed SSH](./assets/07-target-auth-log-failed-ssh.png)

**Cross-Source Telemetry Correlation (Counts from [auth-bruteforce-sample.log](./logs/auth-bruteforce-sample.log) & `wazuh-manager` `ossec-alerts-19.json`):**

| Attack Wave (UTC+7) | Raw `Failed password` Lines (`auth.log.1`) | Wazuh Rule `5763` Alert Timestamp | `firedtimes` |
| :--- | :---: | :--- | :---: |
| Wave 1 (`15:26` to `15:27`) | 54 (25 + 29) | `2026-10-19T15:26:51.480+0700` | 1 |
| Wave 2 (`15:32` to `15:33`) | 54 (25 + 29) | `2026-10-19T15:32:54.177+0700` | 7 |
| Wave 3 (`15:35`) | 48 | `2026-10-19T15:35:20.403+0700` | 13 |
| Wave 4 (`15:37`) | 45 | `2026-10-19T15:37:26.712+0700` | 19 |
| Wave 5 (`15:58`, 23-entry wordlist) | 23 | `2026-10-19T15:58:36.042+0700` | 24 |
| **Total** | **224** | **5 correlated Rule `5763` bursts** | N/A |

Across the five brute-force waves, Wazuh raised:
- **218x Rule `5760`** (Level 5: `sshd: authentication failed.`)
- **24x Rule `5758`** (Level 8: `Maximum authentication attempts exceeded.`)
- **48x Rule `2502`** (Level 10: `syslog: User missed the password more than one time`, MITRE `T1110`)
- **5x Rule `5763`** (Level 10: `sshd: brute force trying to get access to the system. Authentication failed.`, `frequency="8" timeframe="120"`, MITRE `T1110` Credential Access)

![Wazuh Discover SSH Brute Force T1110](./assets/05-wazuh-discover-ssh-bruteforce-t1110.png)
![Wazuh Alerts Log Rule 5763](./assets/09-wazuh-alerts-log-rule-5763.png)
![Wazuh Security Events Rule 5763](./assets/10-wazuh-security-events-rule-5763.png)

---

### Phase 5: Automated VirusTotal IP Enrichment & Alerting

1. **Private IP Quota Protection ([virustotal-integration-sample.jsonl](./logs/virustotal-integration-sample.jsonl)):**
   During the Hydra runs from `192.168.56.102`, `custom-virustotal.py` intercepted each SSH alert, flagged `192.168.56.102` as a private RFC1918 IP, and skipped the outbound API call (**420 skipped entries** for `192.168.56.102`, plus **20** for `192.168.56.101`):
   ```json
   {"timestamp": "2026-10-19T08:58:40.398262", "status": "SKIPPED", "reason": "IP private atau tidak ditemukan", "ip_found": "192.168.56.102"}
   ```

2. **Public Threat Intelligence Validation (`8.8.8.8` & `185.220.101.45`):**
   I injected simulated Rule `5763` alerts containing public IPs to test live VirusTotal API v3 enrichment:
   - **`8.8.8.8`** -> Verdict **`CLEAN`** (`malicious: 0`, `suspicious: 0`, `harmless: 58`, rule level `3`).
   - **`185.220.101.45`** (known Tor exit node) -> Verdict **`MALICIOUS`** (`malicious: 16`, `suspicious: 3`, `harmless: 44`, rule level `12`) logged at `2026-10-19T08:50:47.065106Z` (`15:50:47+0700`).

![VirusTotal Integration Log](./assets/08-virustotal-integration-log.png)

3. **SIEM High-Severity Alert (`Rule 87105`):**
   At `2026-10-19T15:53:23.789+0700`, Wazuh indexed the VirusTotal enrichment record under **Rule `87105`** (Level 12, `groups: ["virustotal"]`, PCI DSS `10.6.1`, `11.4`, GDPR `IV_35.7.d`), correlating alongside Rule `5763` alerts in **Security Events**:

![Security Events Rule 5763 and 87105](./assets/11-wazuh-security-events-rule-5763-and-87105.png)
![VirusTotal Rule 87105 Detail](./assets/12-wazuh-virustotal-rule-87105-detail.png)

---

## Alert Summary (Oct 19, 2026 Session)

Totals pulled from `/var/ossec/logs/alerts/2026/Oct/ossec-alerts-19.json` on `wazuh-manager`:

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

1. **Add Custom Rules for IP-Enriched VirusTotal Events ([local_rules.xml](./configs/local_rules.xml))**:
   Wazuh's stock `0490-virustotal_rules.xml` Rule `87105` interpolates `$(virustotal.source.file)` and `$(virustotal.positives)`, leaving blank placeholders (`VirusTotal: Alert -  -  engines detected this file`) when fed IP-enrichment fields (`virustotal.ip`, `virustotal.malicious`) and mapping to `T1203` (Client Execution). Add a child rule under `87100` matching `<field name="virustotal.verdict">MALICIOUS</field>` for accurate `T1110` / `T1071` descriptions.
2. **Stop Hardcoding API Keys in Integration Scripts**:
   `wazuh-integratord` passes `<api_key>` from `ossec.conf` in `sys.argv[2]`. Read `sys.argv[2]` inside `custom-virustotal.py` so the script holds zero duplicate secrets.
3. **Enable Active Response for Malicious External IPs**:
   Configure `<active-response>` (`firewall-drop` or `host-deny` with a management `<white_list>`) on Rule `87105` (or custom Rule `100100`) to block malicious brute-force IPs once VirusTotal confirms them.
4. **Separate VM Hostnames & Tune Rootcheck False Positives**:
   Assign distinct OS hostnames (`wazuh-manager` vs `target-server`) on cloned lab VMs for clear syslog attribution, and verify `/usr/bin/diff` integrity via `dpkg -V diffutils` before suppressing the Ubuntu `24.04` Rootcheck generic string match.
