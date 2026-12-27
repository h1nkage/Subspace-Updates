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
SKIP_TOP_FOLDERS = {"user", "games", "replays", "textures", "tests"}
SKIP_NAMES = {"thumbs.db", "desktop.ini"}
SKIP_SUFFIXES = {".bak"}
REFUSED_SUFFIXES = {".pdb", ".log", ".dmp", ".tmp", ".ilk", ".ssr", ".sse", ".sav", ".iso", ".wbfs", ".rvz",
                    ".gcz", ".ciso", ".wia", ".gcm", ".brsar"}
GITHUB_FILE_LIMIT = 100 * 1024 * 1024
PQ_PREFIX = b"mldsa65:"
PQ_CONTEXT = b"Subspace update manifest"

updates_repo = Path(__file__).resolve().parent

parser = argparse.ArgumentParser(description="Publish a Subspace version to the updates repo.")
parser.add_argument("version", nargs="?", help="for example 1.0.5 (default: read from Subspace.exe)")
parser.add_argument("--from", dest="source", default=str(updates_repo.parent / "Subspace"),
                    help="release folder (default: the Subspace folder next to Subspace-Updates)")
parser.add_argument("--key", default=str(Path.home() / "Subspace-signing" / "subspace-update.key"),
                    help="private key (default: Subspace-signing\\subspace-update.key)")
parser.add_argument("--pq-key", default=str(Path.home() / "Subspace-signing" / "subspace-update-mldsa.key"),
                    help="post-quantum private key (default: Subspace-signing\\subspace-update-mldsa.key)")
args = parser.parse_args()

if args.version is not None and not re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", args.version):
    sys.exit(f"Version should look like 1.0.5, not {args.version!r}.")

source = Path(args.source).resolve()
key_path = Path(args.key).resolve()

if not source.is_dir():
    sys.exit(f"Release folder not found: {source}")
if not (source / "Subspace.exe").is_file():
    sys.exit(f"No Subspace.exe in {source}. Is that the right folder?")

built = sorted({m.group(0).decode() for m in re.finditer(
    rb"Subspace-\d{1,6}\.\d{1,6}\.\d{1,6}[A-Za-z0-9._+-]*", (source / "Subspace.exe").read_bytes())})
if len(built) != 1:
    sys.exit(f"Can't tell which version Subspace.exe is (found {built or 'none'}).")
built = built[0]
if not re.fullmatch(r"Subspace-\d{1,6}\.\d{1,6}\.\d{1,6}", built):
    sys.exit(f"Subspace.exe is {built}, a test build. Build from the clean release tag first.")
if args.version is not None and built != f"Subspace-{args.version}":
    sys.exit(f"Subspace.exe is {built}, not Subspace-{args.version}.")
version = built
if not key_path.is_file():
    sys.exit(f"Private key not found: {key_path}")
if source == key_path.parent or source in key_path.parents:
    sys.exit(f"The private key is inside the release folder ({source}). Move it out first.")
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

pq_key = None
pq_public_path = updates_repo / "update-pq-public.txt"
if pq_public_path.is_file():
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
    except ImportError:
        sys.exit("Post-quantum signing needs a newer cryptography: py -m pip install -U cryptography")
    pq_path = Path(args.pq_key).resolve()
    if not pq_path.is_file():
        sys.exit(f"Post-quantum private key not found: {pq_path}")
    if source == pq_path.parent or source in pq_path.parents:
        sys.exit(f"The post-quantum private key is inside the release folder ({source}). Move it out first.")
    for parent in [pq_path.parent, *pq_path.parents]:
        if (parent / ".git").exists():
            sys.exit(f"The post-quantum private key is inside a git repo ({parent}). Move it out first.")
    pq_seed = pq_path.read_bytes()
    if len(pq_seed) != 32:
        sys.exit(f"{pq_path} is not a 32-byte ML-DSA-65 seed.")
    pq_key = MLDSA65PrivateKey.from_seed_bytes(pq_seed)
    if pq_key.public_key().public_bytes_raw().hex() != pq_public_path.read_text(encoding="ascii").strip():
        sys.exit("The post-quantum private key doesn't match update-pq-public.txt. Wrong key file?")
else:
    print("No update-pq-public.txt: publishing with the Ed25519 signature only.")

manifest_rel = f"manifests/{version}.manifest"
manifest_path = updates_repo / manifest_rel
if manifest_path.exists():
    sys.exit(f"{manifest_rel} already exists. Each version can only be released once; use a new number.")

latest_path = updates_repo / "latest.json"
if latest_path.is_file():
    published = str(json.loads(latest_path.read_text(encoding="utf-8")).get("version", ""))
    published_match = re.fullmatch(r"Subspace-(\d{1,6})\.(\d{1,6})\.(\d{1,6})", published)
    if not published_match:
        sys.exit(f"latest.json names {published!r}, which is not a release version. Fix it first.")
    new_numbers = tuple(int(part) for part in version[len("Subspace-"):].split("."))
    if new_numbers <= tuple(int(part) for part in published_match.groups()):
        sys.exit(f"{version} is not newer than the published {published}. Nothing was published.")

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
    if path.suffix.lower() in REFUSED_SUFFIXES:
        sys.exit(f"{rel} should not be in a release ({path.suffix} file). Remove it from the release folder first.")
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
    store_path = updates_repo / "content" / file_hash[0:2] / file_hash[2:4] / file_hash[4:]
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
signature_lines = [base64.b64encode(private_key.sign(body))]
if pq_key is not None:
    signature_lines.append(PQ_PREFIX + base64.b64encode(pq_key.sign(body, PQ_CONTEXT)))
signed = body + b"\n" + b"\n".join(signature_lines)

check = gzip.decompress(gzip.compress(signed, compresslevel=9, mtime=0))
boundary = check.rfind(b"\n\n")
checked_body = check[:boundary + 1]
checked_lines = check[boundary + 2:].split(b"\n")
try:
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(EXPECTED_PUBLIC_KEY)).verify(
        base64.b64decode(checked_lines[0]), checked_body
    )
    if pq_key is not None:
        if len(checked_lines) != 2 or not checked_lines[1].startswith(PQ_PREFIX):
            sys.exit("The post-quantum signature line is missing. Nothing was published.")
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(pq_public_path.read_text(encoding="ascii").strip())).verify(
            base64.b64decode(checked_lines[1][len(PQ_PREFIX):]), checked_body, PQ_CONTEXT
        )
except InvalidSignature:
    sys.exit("Signature check failed. Nothing was published.")

manifest_path.parent.mkdir(parents=True, exist_ok=True)
manifest_path.write_bytes(gzip.compress(signed, compresslevel=9, mtime=0))

latest = {"version": version, "manifest": manifest_rel, "content-store": "content/"}
latest_path.write_text(json.dumps(latest, indent=2) + "\n", encoding="utf-8")

print(f"Released {version} from {source}")
print(f"  Files in this version: {len(entries)}")
print(f"  New or changed, added to content: {added} ({added_bytes / (1024 * 1024):.1f} MB compressed)")
print(f"  Unchanged, already in content: {len(entries) - added}")
print()
print("Now commit and push Subspace-Updates in GitHub Desktop to publish it.")
