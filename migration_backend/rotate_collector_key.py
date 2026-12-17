"""Rotate one collector key while retaining the previous key for overlap."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
from pathlib import Path


def rotate_keyring(path: Path, collector_id: str) -> str:
    document = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    previous = document.get(collector_id, {}).get("active")
    new_secret = secrets.token_urlsafe(48)
    document[collector_id] = {"active": new_secret, "previous": previous}
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temporary:
        json.dump(document, temporary)
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    os.replace(temporary_path, path)
    path.chmod(0o600)
    return new_secret


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--collector-id", required=True)
    arguments = parser.parse_args()
    secret = rotate_keyring(arguments.file, arguments.collector_id)
    print(f"Collector {arguments.collector_id} rotated.")
    print("New secret (store securely and do not log it):")
    print(secret)


if __name__ == "__main__":
    main()
