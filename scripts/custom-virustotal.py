#!/usr/bin/env python3
# Wazuh - VirusTotal Integration Script
# For SOC Lab Project

import sys
import os
import json
import ipaddress
import urllib.request
import urllib.parse
from datetime import datetime

# =============================================
# GANTI DENGAN API KEY VIRUSTOTAL KAMU!
# =============================================
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
# =============================================

def is_public_ip(ip):
    """Cek apakah IP adalah public (bukan private/loopback)"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return not (
            ip_obj.is_private or
            ip_obj.is_loopback or
            ip_obj.is_link_local or
            ip_obj.is_multicast
        )
    except ValueError:
        return False

def query_virustotal(ip):
    """Query IP ke VirusTotal API v3"""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "x-apikey": VT_API_KEY,
        "Accept": "application/json"
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return json.loads(response.read().decode())
    except Exception as e:
        return {"error": str(e)}

def parse_alert(alert_file):
    """Baca dan parse file alert dari Wazuh"""
    with open(alert_file) as f:
        return json.load(f)

def send_event(output_file, alert, vt_result, ip):
    """Kirim hasil enrichment kembali ke Wazuh"""
    
    # Ambil stats dari VirusTotal
    stats = vt_result.get("data", {}).get("attributes", {}).get(
        "last_analysis_stats", {}
    )
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    
    # Tentukan verdict
    if malicious > 0:
        verdict = "MALICIOUS"
        level   = 12
    elif suspicious > 0:
        verdict = "SUSPICIOUS"
        level   = 8
    else:
        verdict = "CLEAN"
        level   = 3

    # Buat event enrichment
    enriched = {
        "timestamp"        : datetime.utcnow().isoformat(),
        "integration"      : "virustotal",
        "virustotal"       : {
            "ip"           : ip,
            "verdict"      : verdict,
            "malicious"    : malicious,
            "suspicious"   : suspicious,
            "harmless"     : harmless,
            "permalink"    : f"https://virustotal.com/gui/ip-address/{ip}"
        },
        "original_alert"   : alert,
        "rule"             : {
            "level"        : level,
            "description"  : f"VirusTotal: IP {ip} is {verdict}"
        }
    }

    with open(output_file, "a") as f:
        f.write(json.dumps(enriched) + "\n")

def main():
    # Wazuh memanggil script dengan 3 argumen
    if len(sys.argv) < 4:
        print("Usage: virustotal.py <alert_file> <api_key> <hook_url>")
        sys.exit(1)

    alert_file  = sys.argv[1]
    output_file = "/var/ossec/logs/integrations/virustotal.log"

    # Pastikan folder output ada
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    # Parse alert
    try:
        alert = parse_alert(alert_file)
    except Exception as e:
        sys.exit(1)

    # Cari IP di alert
    ip = None
    for field in ["data.srcip", "data.src_ip"]:
        parts = field.split(".")
        val = alert
        for p in parts:
            val = val.get(p, {}) if isinstance(val, dict) else None
        if val and isinstance(val, str):
            ip = val
            break

    # Fallback cari di semua field
    if not ip:
        raw = json.dumps(alert)
        import re
        ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw)
        for candidate in ips:
            if is_public_ip(candidate):
                ip = candidate
                break

    # Skip kalau tidak ada public IP
    if not ip or not is_public_ip(ip):
        # Tulis debug log sebelum skip
        with open("/var/ossec/logs/integrations/virustotal.log", "a") as f:
            f.write(json.dumps({
                "timestamp": datetime.utcnow().isoformat(),
                "status": "SKIPPED",
                "reason": "IP private atau tidak ditemukan",
                "ip_found": ip if ip else "none"
            }) + "\n")
        sys.exit(0)

    # Query VirusTotal
    vt_result = query_virustotal(ip)

    # Simpan hasil
    send_event(output_file, alert, vt_result, ip)
    sys.exit(0)

if __name__ == "__main__":
    main()
