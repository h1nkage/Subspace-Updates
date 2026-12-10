# Copyright 2026 Hinkage
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
except ImportError:
    sys.exit("This needs a newer cryptography: py -m pip install -U cryptography")

updates_repo = Path(__file__).resolve().parent

parser = argparse.ArgumentParser(description="Make the post-quantum (ML-DSA-65) update signing key.")
parser.add_argument("--key", default=str(Path.home() / "Subspace-signing" / "subspace-update-mldsa.key"),
                    help="where to write the private key (default: Subspace-signing\\subspace-update-mldsa.key)")
args = parser.parse_args()

key_path = Path(args.key).resolve()
public_path = updates_repo / "update-pq-public.txt"
if key_path.exists():
    sys.exit(f"{key_path} already exists. Delete it yourself first if you really mean to replace it.")
if public_path.exists():
    sys.exit(f"{public_path} already exists: a post-quantum key was already made.")
for parent in [key_path.parent, *key_path.parents]:
    if (parent / ".git").exists():
        sys.exit(f"{key_path.parent} is inside a git repo ({parent}). Keep the private key out of repos.")

seed = os.urandom(32)
public_hex = MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw().hex()
key_path.parent.mkdir(parents=True, exist_ok=True)
with open(key_path, "xb") as f:
    f.write(seed)
public_path.write_text(public_hex + "\n", encoding="ascii")
print(f"Private key: {key_path}  (back it up next to subspace-update.key, never share it)")
print(f"Public key:  {public_path}")
print("Next: the public key goes into Subspace-bld\\Source\\Core\\UpdaterCommon\\UpdatePqKey.h.")
