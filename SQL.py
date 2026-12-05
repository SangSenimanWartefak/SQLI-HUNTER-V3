#!/usr/bin/env python3
"""
SangSenimanWartefak SQLi Hunter v3.0
Canggih, Cepat (Binary-Search), dan Terintegrasi Sqlmap.

Author: SangSenimanWartefak
Teknik: Binary-search chunking (Arjun-style) + Multi-signal anomaly detection.
"""

import argparse
import random
import string
import sys
import time
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import List, Set, Tuple, Optional

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    sys.stderr.write("butuh: pip install requests beautifulsoup4\n")
    raise SystemExit(2)

requests.packages.urllib3.disable_warnings()

# --- KONFIGURASI ---
TOOL_NAME = "SangSenimanWartefak SQLi Hunter"
VERSION = "3.0"
UA = "SangSenimanWartefak/3.0 (Advanced SQLi Hunter)"

# Parameter SQLi (tetap dipertahankan)
SQLI_PARAMS = {
    "id", "user", "userid", "uid", "pid", "product_id", "cat", "category_id",
    "page", "p", "post_id", "article_id", "file", "path", "search", "q", "query",
    "sort", "orderby", "action", "cmd", "debug", "test", "admin", "num", "limit",
    "offset", "start", "from", "to", "year", "month", "date", "price"
}

@dataclass
class ParamHit:
    url: str
    param: str
    evidence: str
    verified: bool = False

class SenimanSQLiHunterV3:
    def __init__(self, base_url: str, timeout: int = 15, delay: float = 0.2):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA})
        self.session.verify = False
        self.visited: Set[str] = set()
        self.hits: List[ParamHit] = []
        # Untuk deduplikasi (path, param)
        self.seen_targets: Set[Tuple[str, str]] = set()
        # Baseline untuk perbandingan
        self.baseline: Optional[requests.Response] = None

    def _fetch(self, url: str, params: Optional[dict] = None, method: str = "GET") -> Optional[requests.Response]:
        try:
            time.sleep(self.delay)
            if method == "GET":
                # Gabungkan params ke URL jika ada
                if params:
                    parsed = urllib.parse.urlparse(url)
                    qs = urllib.parse.parse_qsl(parsed.query)
                    qs.extend(params.items())
                    url = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(qs)))
                return self.session.get(url, timeout=self.timeout, allow_redirects=True)
            elif method == "POST":
                return self.session.post(url, data=params, timeout=self.timeout, allow_redirects=True)
        except Exception:
            return None

    def _get_baseline(self, url: str) -> Optional[requests.Response]:
        """Ambil respons baseline untuk perbandingan."""
        if self.baseline and self.baseline.url == url:
            return self.baseline
        resp = self._fetch(url)
        if resp:
            self.baseline = resp
        return resp

    def _is_anomaly(self, baseline: requests.Response, test: requests.Response) -> Tuple[bool, str]:
        """Deteksi anomali multi-sinyal (mirip Arjun/Param Miner)."""
        if not baseline or not test:
            return False, ""
        
        evidences = []
        
        # 1. Status Code berbeda
        if test.status_code != baseline.status_code:
            evidences.append(f"status {baseline.status_code}->{test.status_code}")
        
        # 2. Panjang Body berbeda signifikan (>50 char)
        if abs(len(test.text) - len(baseline.text)) > 50:
            evidences.append("length diff")
        
        # 3. Refleksi nilai (jika kita mengirim nilai unik)
        # (Ini akan dicek di method probe)
        
        # 4. Header menarik berubah (Location, X-*)
        for h in ["Location", "X-Powered-By", "Server"]:
            if baseline.headers.get(h) != test.headers.get(h):
                evidences.append(f"header {h}")
                break
        
        if evidences:
            return True, ", ".join(evidences)
        return False, ""

    def _probe_candidates(self, url: str, candidates: List[str]) -> Optional[str]:
        """
        Binary-search chunking: Kirim kandidat dalam batch.
        Jika ada anomali, belah batch untuk isolasi parameter.
        """
        baseline = self._get_baseline(url)
        if not baseline:
            return None

        # Marker unik untuk mendeteksi refleksi
        marker = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))
        
        # Batch size awal (bisa di-tune, misal 20-50)
        batch_size = 20
        
        for i in range(0, len(candidates), batch_size):
            chunk = candidates[i:i+batch_size]
            # Buat payload: setiap param diisi marker
            payload = {p: marker for p in chunk}
            
            test_resp = self._fetch(url, params=payload)
            if not test_resp:
                continue

            # Cek anomali global pada chunk ini
            is_anom, evidence = self._is_anomaly(baseline, test_resp)
            
            # Cek refleksi marker (jika ada di body, berarti salah satu param hidup)
            if marker in test_resp.text:
                is_anom = True
                evidence = "reflected marker"

            if is_anom:
                # Jika anomali terdeteksi di batch, cari spesifik param dengan binary search
                # (Implementasi sederhana: uji satu per satu di chunk ini)
                for p in chunk:
                    single_payload = {p: marker}
                    single_resp = self._fetch(url, params=single_payload)
                    if not single_resp:
                        continue
                    # Cek anomali individual
                    is_single_anom, single_evidence = self._is_anomaly(baseline, single_resp)
                    if marker in single_resp.text:
                        is_single_anom = True
                        single_evidence = "reflected"
                    
                    if is_single_anom:
                        # Verifikasi tambahan: kirim nilai '1' dan '1\''
                        # (Opsional, untuk memastikan bukan false positive)
                        return p  # Kembalikan param pertama yang hidup
        return None

    def crawl_and_hunt(self, start_url: str, max_depth: int = 2):
        """Crawl BFS, ekstrak parameter, lalu uji dengan binary-search."""
        queue = deque([(start_url, 0)])
        base_domain = urllib.parse.urlparse(start_url).netloc

        while queue:
            current, depth = queue.popleft()
            if current in self.visited or depth > max_depth:
                continue
            self.visited.add(current)

            # 1. Ekstrak parameter dari URL saat ini
            parsed = urllib.parse.urlparse(current)
            if parsed.query:
                params = [k for k, v in urllib.parse.parse_qsl(parsed.query)]
                # Filter yang masuk kamus SQLi
                candidates = [p for p in params if p.lower() in SQLI_PARAMS]
                if candidates:
                    # Deduplikasi
                    for p in candidates:
                        key = (parsed.path, p)
                        if key not in self.seen_targets:
                            self.seen_targets.add(key)
                            # Uji parameter ini dengan teknik binary-search/probing
                            hit_param = self._probe_candidates(current, [p])
                            if hit_param:
                                self.hits.append(ParamHit(current, hit_param, "anomaly detected"))
                                print(f"  [HIT] {current} -> {hit_param}")

            # 2. Crawl link baru
            if depth < max_depth:
                resp = self._fetch(current)
                if resp:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    for a in soup.find_all("a", href=True):
                        abs_url = urllib.parse.urljoin(current, a["href"])
                        if urllib.parse.urlparse(abs_url).netloc == base_domain:
                            # Prioritaskan link dengan query
                            if urllib.parse.urlparse(abs_url).query:
                                queue.appendleft((abs_url, depth + 1))
                            else:
                                queue.append((abs_url, depth + 1))

    def run(self, max_depth: int = 2) -> List[ParamHit]:
        print(f"[*] {TOOL_NAME} v{VERSION} memindai: {self.base}")
        self.crawl_and_hunt(self.base, max_depth)
        print(f"[+] Selesai. Ditemukan {len(self.hits)} parameter SQLi potensial.")
        return self.hits

def print_banner():
    print(r"""
   _____                  _____              _             _
  / ____|                / ____|            (_)           (_)
 | (___   __ _ _ __   __| (___   ___ _ __   _ _ __ ___   _ _ __
  \___ \ / _` | '_ \ / _` |\___ \ / _ \ '_ \| | '_ ` _ \ | | '_ \
  ____) | (_| | | | | (_| |____) |  __/ | | | | | | | | || | | | |
 |_____/ \__,_|_| |_|\__, |_____/ \___|_| |_|_|_| |_| |_|/ |_| |_|
                      __/ |                          |__/
                     |___/
     S A N G S E N I M A N W A R T E F A K
     S Q L i   H u n t e r   v{version}   (Binary-Search Engine)
    """.format(version=VERSION))

def main():
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v3.0")
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("--depth", type=int, default=2, help="Kedalaman crawl (default: 2)")
    parser.add_argument("--output", default="seniman_sqli_targets.txt", help="File output untuk sqlmap")
    args = parser.parse_args()

    print_banner()
    hunter = SenimanSQLiHunterV3(args.url)
    hits = hunter.run(max_depth=args.depth)

    if hits:
        with open(args.output, "w") as f:
            for hit in hits:
                f.write(hit.url + "\n")
        print(f"\n[+] {len(hits)} URL siap diumpankan ke sqlmap.")
        print(f"[+] File: {args.output}")
        print(f"\n[i] Eksekusi otomatis dengan sqlmap (crawl + forms):")
        print(f"    sqlmap -m {args.output} --batch --crawl=2 --forms --level=3 --risk=2 --random-agent --threads=5")
    else:
        print("\n[-] Tidak ada parameter SQLi yang ditemukan.")

if __name__ == "__main__":
    main()
