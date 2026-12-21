#!/usr/bin/env python3
"""Every event topic the reader knows is the hash of an event the pool's Solidity declares.

  topics.py <darkpool checkout> <event.rs>

Reads the declarations from the contracts themselves and hashes them with `cast`.
"""
import pathlib
import re
import subprocess
import sys

contracts, reader = pathlib.Path(sys.argv[1]) / "packages/evm-contracts/contracts", sys.argv[2]
declared = {}
for path in contracts.rglob("*.sol"):
    if "test" in path.parts:
        continue
    source = re.sub(r"//[^\n]*|/\*.*?\*/", "", path.read_text(), flags=re.S)
    for name, args in re.findall(r"\bevent\s+(\w+)\s*\(([^)]*)\)", source):
        types = [arg.split()[0] for arg in args.split(",") if arg.strip()]
        declared.setdefault(name, set()).add(f"{name}({','.join(types)})")

known = re.findall(
    r'/// `keccak256\("(\w+)\(([^)]*)\)"\)`\.\npub const \w+: \[u8; 32\] = \[(.*?)\];', open(reader).read(), re.S
)
failures = 0 if len(known) == 8 else 1
for name, args, body in known:
    abi = f"{name}({args})"
    topic = "0x" + "".join(re.findall(r"0x([0-9a-f]{2})", body))
    hashed = subprocess.run(["cast", "keccak", abi], capture_output=True, text=True, check=True).stdout.strip()
    ok = declared.get(name) == {abi} and hashed == topic
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {topic[:10]} {abi}" + ("" if ok else f" declared {declared.get(name)}, hash {hashed[:10]}"))
sys.exit(1 if failures else 0)
