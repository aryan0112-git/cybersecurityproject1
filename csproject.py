"""
File Integrity Verification using SHA-256
Cyber Security mini-project

Run:
    python file_integrity.py create-samples
    python file_integrity.py scan
    # Edit sample_files/notice.txt, then run:
    python file_integrity.py scan

This demo monitors only files in the local sample_files folder.
"""
from pathlib import Path
import hashlib
import json
import sys

BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = BASE_DIR / "sample_files"
BASELINE_FILE = BASE_DIR / "baseline_hashes.json"

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            digest.update(chunk)
    return digest.hexdigest()

def create_samples():
    TARGET_DIR.mkdir(exist_ok=True)
    samples = {
        "notice.txt": "College Cyber Security Lab - approved sample file.\\n",
        "configuration.txt": "Firewall status: enabled\\nAccess: authorized users only\\n",
        "readme.txt": "This folder is used for a file integrity demonstration.\\n",
    }
    for name, content in samples.items():
        path = TARGET_DIR / name
        if not path.exists():
            path.write_text(content, encoding="utf-8")
    print(f"Created sample files in: {TARGET_DIR}")

def scan():
    if not TARGET_DIR.exists():
        print("Sample folder not found. Run: python file_integrity.py create-samples")
        return
    current = {}
    for path in sorted(TARGET_DIR.iterdir()):
        if path.is_file():
            current[path.name] = sha256_file(path)

    if not BASELINE_FILE.exists():
        BASELINE_FILE.write_text(json.dumps(current, indent=4), encoding="utf-8")
        print("Baseline created. Run scan again after modifying a sample file.")
        for name, digest in current.items():
            print(f"[BASELINE] {name}: {digest}")
        return

    baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    print("\\nFILE INTEGRITY REPORT")
    print("=" * 60)
    for name, digest in current.items():
        if name not in baseline:
            print(f"[NEW FILE]  {name}")
        elif baseline[name] == digest:
            print(f"[UNCHANGED] {name}")
        else:
            print(f"[MODIFIED]  {name}")
    for name in baseline:
        if name not in current:
            print(f"[MISSING]   {name}")
    print("=" * 60)
    print("Note: A changed hash indicates a content change, not necessarily an attack.")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].lower() == "create-samples":
        create_samples()
    else:
        scan()
