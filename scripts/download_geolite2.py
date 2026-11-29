"""Download the MaxMind GeoLite2-City database into onyx-api/data/.

The .mmdb file is not committed: it exceeds GitHub's recommended file size
and its licence (GeoLite2 EULA) does not allow redistribution in a public
repository. Each user downloads it with their own free MaxMind account.

Usage:
    1. Create a free account: https://www.maxmind.com/en/geolite2/signup
    2. Generate a licence key (Account > Manage License Keys).
    3. Set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY in the environment or in .env
    4. python scripts/download_geolite2.py

Without the database, the API still starts: GeoIPResolver falls back to its
known-IP map and deterministic default locations.
"""

from __future__ import annotations

import base64
import io
import os
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "onyx-api" / "data" / "GeoLite2-City.mmdb"
URL = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"


def read_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def main() -> int:
    dotenv = read_dotenv(ROOT / ".env")
    account = os.environ.get("MAXMIND_ACCOUNT_ID") or dotenv.get("MAXMIND_ACCOUNT_ID")
    key = os.environ.get("MAXMIND_LICENSE_KEY") or dotenv.get("MAXMIND_LICENSE_KEY")
    if not account or not key:
        print("Set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY (environment or .env).", file=sys.stderr)
        return 1

    token = base64.b64encode(f"{account}:{key}".encode()).decode()
    request = urllib.request.Request(URL, headers={"Authorization": f"Basic {token}"})
    print("Downloading GeoLite2-City from MaxMind...")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            archive = response.read()
    except urllib.error.HTTPError as exc:
        print(f"Download failed: HTTP {exc.code} (check the account ID and licence key).", file=sys.stderr)
        return 1

    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = next((m for m in tar.getmembers() if m.name.endswith("GeoLite2-City.mmdb")), None)
        if member is None:
            print("GeoLite2-City.mmdb not found in the archive.", file=sys.stderr)
            return 1
        data = tar.extractfile(member).read()

    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_bytes(data)
    print(f"Saved {TARGET} ({len(data) / 1_000_000:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
