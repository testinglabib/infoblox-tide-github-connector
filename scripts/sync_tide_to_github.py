import csv
import json
import os
import sys
from datetime import datetime, timezone

import requests

# ==========================================
# KONFIGURASI (Diambil dari GitHub Secrets)
# ==========================================
INFOBLOX_API_KEY = os.environ.get("INFOBLOX_API_KEY", "").strip()
INFOBLOX_BASE_URL = "https://csp.infoblox.com"

# Filter penarikan feed dari TIDE (bisa diubah sesuai kebutuhan demo)
TIDE_THREAT_TYPE = os.environ.get("TIDE_THREAT_TYPE", "host")        # host, ip, url
TIDE_THREAT_CLASS = os.environ.get("TIDE_THREAT_CLASS", "Phishing")  # Kosongkan "" untuk semua class
TIDE_RLIMIT = int(os.environ.get("TIDE_RLIMIT", "100"))              # Jumlah maksimal IOC yang ditarik

OUTPUT_DIR = "feeds"
OUT_JSON = os.path.join(OUTPUT_DIR, "outbound_tide_threats.json")
OUT_CSV = os.path.join(OUTPUT_DIR, "outbound_tide_threats.csv")
OUT_TXT = os.path.join(OUTPUT_DIR, "outbound_tide_domains.txt")


def fetch_tide_active_threats() -> list[dict]:
    url = f"{INFOBLOX_BASE_URL}/tide/api/data/threats/state"
    headers = {
        "Authorization": f"Token {INFOBLOX_API_KEY}",
        "Content-Type": "application/json"
    }
    params = {
        "type": TIDE_THREAT_TYPE,
        "rlimit": TIDE_RLIMIT,
        "data_format": "json"
    }
    if TIDE_THREAT_CLASS:
        params["class"] = TIDE_THREAT_CLASS

    print(f"[INFO] Menarik Active Threats dari Infoblox TIDE: {url} | params={params}")
    resp = requests.get(url, headers=headers, params=params, timeout=60)

    if resp.status_code != 200:
        print(f"[ERROR] Gagal menarik data dari TIDE. HTTP {resp.status_code}: {resp.text}")
        sys.exit(1)

    data = resp.json()
    threats = data.get("threat", [])
    print(f"[SUCCESS] Berhasil menerima {len(threats)} indikator aktif dari Infoblox TIDE.")
    return threats


def save_outputs(threats: list[dict]):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    fetched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Simpan JSON lengkap
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump({
            "fetched_at_utc": fetched_at,
            "source": "Infoblox Threat Defense Cloud (TIDE)",
            "total_records": len(threats),
            "threats": threats
        }, f, indent=2)

    # 2. Simpan CSV terstruktur
    csv_fields = ["host", "type", "class", "property", "profile", "threat_level", "confidence", "detected", "expiration"]
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields, extrasaction="ignore")
        writer.writeheader()
        for item in threats:
            writer.writerow(item)

    # 3. Simpan daftar domain polos (.txt) agar siap konsumsi firewall/SIEM via Raw URL
    domains = sorted({item.get("host") for item in threats if item.get("host")})
    with open(OUT_TXT, "w", encoding="utf-8") as f:
        f.write(f"# Infoblox TIDE Active Feed - Updated {fetched_at}\n")
        for d in domains:
            f.write(f"{d}\n")

    print(f"[INFO] Output berhasil disimpan:")
    print(f"  - JSON : {OUT_JSON}")
    print(f"  - CSV  : {OUT_CSV}")
    print(f"  - TXT  : {OUT_TXT} ({len(domains)} domain unik)")

    if domains:
        print("[INFO] Contoh 5 domain pertama dari Infoblox TIDE:")
        for d in domains[:5]:
            print(f"  - {d}")


def main():
    if not INFOBLOX_API_KEY:
        print("[ERROR] Environment variable INFOBLOX_API_KEY wajib diisi.")
        sys.exit(1)

    threats = fetch_tide_active_threats()
    save_outputs(threats)


if __name__ == "__main__":
    main()
