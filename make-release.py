import argparse
import base64
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

EXPECTED_PUBLIC_KEY = "8b648cdd9b0a9487eda0ae81d28b63f8b478d95340193517cd8e4cc186fe50dc"
SKIP_TOP_FOLDERS = {"user", "games"}
SKIP_NAMES = {"thumbs.db", "desktop.ini"}
SKIP_SUFFIXES = {".bak"}
GITHUB_FILE_LIMIT = 100 * 1024 * 1024

updates_repo = Path(__file__).resolve().parent

parser = argparse.ArgumentParser(description="Publish a Subspace version to the updates repo.")
parser.add_argument("version", help="for example 1.0.5")
parser.add_argument("--from", dest="source", default=str(Path.home() / "Desktop" / "Subspace"),
                    help="release folder (default: Desktop\\Subspace)")
parser.add_argument("--key", default=str(Path.home() / "Subspace-signing" / "subspace-update.key"),
                    help="private key (default: Subspace-signing\\subspace-update.key)")
parser.add_argument("--notes", action="append", default=[],
                    help="one line of release notes; repeat for more lines")
parser.add_argument("--notes-file", help="text file of release notes, one line per item")
args = parser.parse_args()

notes = [line.strip() for line in args.notes if line.strip()]
if args.notes_file:
    notes_path = Path(args.notes_file)
    if not notes_path.is_file():
        sys.exit(f"Notes file not found: {notes_path}")
    for line in notes_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith(("- ", "* ")):
            line = line[2:].strip()
        if line:
            notes.append(line)

if not re.fullmatch(r"\d+(\.\d+)+", args.version):
    sys.exit(f"Version should look like 1.0.5, not {args.version!r}.")
version = f"Subspace-{args.version}"

source = Path(args.source).resolve()
key_path = Path(args.key).resolve()

if not source.is_dir():
    sys.exit(f"Release folder not found: {source}")
if not (source / "Subspace.exe").is_file():
    sys.exit(f"No Subspace.exe in {source}. Is that the right folder?")
if not key_path.is_file():
    sys.exit(f"Private key not found: {key_path}")
for parent in [key_path.parent, *key_path.parents]:
    if (parent / ".git").exists():
        sys.exit(f"The private key is inside a git repo ({parent}). Move it out first.")

key_bytes = key_path.read_bytes()
if len(key_bytes) != 32:
    sys.exit(f"{key_path} is not a 32-byte Ed25519 private key.")
private_key = Ed25519PrivateKey.from_private_bytes(key_bytes)
public_bytes = private_key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
if public_bytes.hex() != EXPECTED_PUBLIC_KEY:
    sys.exit("This private key doesn't match the public key built into Subspace. Wrong key file?")

manifest_rel = f"manifests/{version}.manifest"
manifest_path = updates_repo / manifest_rel
if manifest_path.exists():
    sys.exit(f"{manifest_rel} already exists. Each version can only be released once; use a new number.")

files = []
for path in sorted(source.rglob("*")):
    if not path.is_file():
        continue
    rel = path.relative_to(source)
    if rel.parts[0].lower() in SKIP_TOP_FOLDERS:
        continue
    if path.name.lower() in SKIP_NAMES or path.suffix.lower() in SKIP_SUFFIXES:
        continue
    if path.suffix.lower() == ".key" or "private" in path.name.lower():
        sys.exit(f"{rel} looks like a key or private file. Remove it from the release folder first.")
    name = rel.as_posix()
    if "\t" in name or "\n" in name:
        sys.exit(f"File name contains a tab or newline: {name!r}")
    files.append((name, path))

if not files:
    sys.exit(f"No files found in {source}.")

entries = []
added = 0
added_bytes = 0
for name, path in files:
    data = path.read_bytes()
    file_hash = hashlib.sha256(data).digest()[:16].hex()
    entries.append((name, file_hash))
    store_path = updates_repo / "content" / file_hash[0:2] / file_hash[2:4] / file_hash
    if store_path.exists():
        continue
    packed = gzip.compress(data, compresslevel=9, mtime=0)
    if len(packed) > GITHUB_FILE_LIMIT:
        sys.exit(f"{name} is {len(packed) // (1024 * 1024)} MB compressed, over GitHub's 100 MB limit.")
    store_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = store_path.with_suffix(".tmp")
    tmp.write_bytes(packed)
    tmp.replace(store_path)
    added += 1
    added_bytes += len(packed)

body = "".join(f"{name}\t{file_hash}\n" for name, file_hash in entries).encode("utf-8")
signature = private_key.sign(body)
signed = body + b"\n" + base64.b64encode(signature)

check = gzip.decompress(gzip.compress(signed, compresslevel=9, mtime=0))
boundary = check.rfind(b"\n\n")
try:
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(EXPECTED_PUBLIC_KEY)).verify(
        base64.b64decode(check[boundary + 2:]), check[:boundary + 1]
    )
except InvalidSignature:
    sys.exit("Signature check failed. Nothing was published.")

manifest_path.parent.mkdir(parents=True, exist_ok=True)
manifest_path.write_bytes(gzip.compress(signed, compresslevel=9, mtime=0))

latest = {"version": version, "manifest": manifest_rel, "content-store": "content/", "notes": notes}
(updates_repo / "latest.json").write_text(json.dumps(latest, indent=2) + "\n", encoding="utf-8")

print(f"Released {version} from {source}")
print(f"  Files in this version: {len(entries)}")
print(f"  New or changed, added to content: {added} ({added_bytes / (1024 * 1024):.1f} MB compressed)")
print(f"  Unchanged, already in content: {len(entries) - added}")
print(f"  Release notes: {len(notes)} line(s)" if notes else "  Release notes: none")
print()
print("Now commit and push Subspace-Updates in GitHub Desktop to publish it.")
