import csv
import gzip
import io
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

# ==========================================
# KONFIGURASI (Diambil dari GitHub Secrets)
# ==========================================
INFOBLOX_API_KEY = os.environ.get("INFOBLOX_API_KEY", "").strip()
TIDE_PROFILE = os.environ.get("INFOBLOX_TIDE_PROFILE", "").strip()
PHISHTANK_APP_KEY = os.environ.get("PHISHTANK_APP_KEY", "").strip()

INFOBLOX_BASE_URL = "https://csp.infoblox.com"
MAX_RECORDS = int(os.environ.get("MAX_RECORDS", "50"))  # Batas IOC per sync agar PoC cepat
OUTPUT_DIR = "feeds"
OUTPUT_JSON = os.path.join(OUTPUT_DIR, "inbound_phishtank_to_tide.json")

# Whitelist domain hosting/cloud populer agar tidak false-positive saat tes DNS
SAFE_SUFFIXES = (
    "google.com", "googleapis.com", "googleusercontent.com", "forms.gle",
    "github.io", "github.com", "gitlab.io", "bitbucket.io",
    "amazonaws.com", "azurewebsites.net", "windows.net", "sharepoint.com",
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "herokuapp.com", "wixsite.com",
    "blogspot.com", "wordpress.com", "canva.site", "linktr.ee",
    "bit.ly", "tinyurl.com", "t.co", "dropbox.com", "onedrive.live.com",
    "docs.google.com", "sites.google.com", "drive.google.com", "weebly.com"
)


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def is_safe_shared_domain(hostname: str) -> bool:
    return any(hostname == s or hostname.endswith("." + s) for s in SAFE_SUFFIXES)


def fetch_phishtank_hosts(limit: int) -> list[dict]:
    """Unduh feed online-valid.csv.gz dari PhishTank dan ekstrak record tipe host."""
    if PHISHTANK_APP_KEY:
        url = f"https://data.phishtank.com/data/{PHISHTANK_APP_KEY}/online-valid.csv.gz"
    else:
        url = "https://data.phishtank.com/data/online-valid.csv.gz"

    # PhishTank mewajibkan User-Agent deskriptif agar tidak langsung kena rate-limit
    headers = {
        "User-Agent": "phishtank/infoblox-tide-github-connector-poc"
    }

    print(f"[INFO] Mengunduh feed PhishTank dari: {url}")
    resp = requests.get(url, headers=headers, timeout=60, allow_redirects=True)
    resp.raise_for_status()

    # Dekompresi gzip
    with gzip.GzipFile(fileobj=io.BytesIO(resp.content)) as gz:
        csv_text = gz.read().decode("utf-8", errors="ignore")

    reader = csv.DictReader(io.StringIO(csv_text))
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    seen_hosts = set()
    records = []

    for row in reader:
        raw_url = (row.get("url") or "").strip()
        if not raw_url:
            continue

        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower().strip(".")

        # Validasi: harus hostname valid, bukan IP, bukan shared cloud domain
        if not host or "." not in host or is_ip_address(host):
            continue
        if is_safe_shared_domain(host) or host in seen_hosts:
            continue

        seen_hosts.add(host)

        # Format waktu deteksi dari PhishTank (ISO 8601) atau fallback ke UTC saat ini
        sub_time = (row.get("submission_time") or "").strip()
        try:
            dt = datetime.fromisoformat(sub_time.replace("Z", "+00:00"))
            detected_iso = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            detected_iso = now_iso

        records.append({
            "host": host,
            "class": "Phishing",
            "property": "Phishing_Generic",
            "detected": detected_iso,
            "duration": "7d",
            "confidence": 80,
            "threat_level": 80
        })

        if len(records) >= limit:
            break

    print(f"[INFO] Berhasil mengekstrak {len(records)} domain phishing unik dari PhishTank.")
    return records


def submit_to_tide(records: list[dict]) -> dict:
    """Kirim batch JSON ke Infoblox TIDE API."""
    payload = {
        "feed": {
            "profile": TIDE_PROFILE,
            "record_type": "host",
            "record": records
        }
    }

    # Simpan salinan payload ke repo GitHub sebagai audit/bukti
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[INFO] Snapshot payload disimpan ke {OUTPUT_JSON}")

    submit_url = f"{INFOBLOX_BASE_URL}/tide/api/data/batches"
    headers = {
        "Authorization": f"Token {INFOBLOX_API_KEY}",
        "Content-Type": "application/json"
    }
    params = {"profile": TIDE_PROFILE}

    print(f"[INFO] Mengirim {len(records)} IOC ke Infoblox TIDE profile '{TIDE_PROFILE}'...")
    resp = requests.post(submit_url, headers=headers, params=params, json=payload, timeout=60)

    if resp.status_code not in (200, 201, 202):
        print(f"[ERROR] Gagal submit ke TIDE. HTTP {resp.status_code}: {resp.text}")
        sys.exit(1)

    result = resp.json()
    print(f"[SUCCESS] Batch berhasil diterima TIDE: {json.dumps(result, indent=2)}")

    # Cek status pemrosesan batch jika batch_id tersedia
    batch_id = result.get("batch_id") or result.get("id")
    if batch_id:
        time.sleep(5)
        status_url = f"{INFOBLOX_BASE_URL}/tide/api/data/batches/{batch_id}"
        status_resp = requests.get(status_url, headers={"Authorization": f"Token {INFOBLOX_API_KEY}"}, timeout=30)
        if status_resp.ok:
            print(f"[INFO] Status Batch {batch_id}: {json.dumps(status_resp.json(), indent=2)}")

    return result


def main():
    if not INFOBLOX_API_KEY or not TIDE_PROFILE:
        print("[ERROR] Environment variable INFOBLOX_API_KEY dan INFOBLOX_TIDE_PROFILE wajib diisi.")
        sys.exit(1)

    records = fetch_phishtank_hosts(MAX_RECORDS)
    if not records:
        print("[WARN] Tidak ada domain valid yang ditemukan dari PhishTank.")
        sys.exit(1)

    print("[INFO] Contoh 5 domain pertama yang akan dikirim ke TIDE:")
    for r in records[:5]:
        print(f"  - {r['host']} (detected: {r['detected']})")

    submit_to_tide(records)


if __name__ == "__main__":
    main()
