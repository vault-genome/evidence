#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Holds this repository to what it says of itself, and names each fault:

  - MANIFEST.sha256 names every file under runs/, proofs/ and readings/, each
    with its sum, and no other;
  - a record's own list of sums (sha256sums.txt, SHA256SUMS) names files that
    are there, with the bytes they had when the list was made: a log that went
    on after it begins with them. What a list names and the record does not
    hold is told in tools/not-kept.json, with the reason;
  - no file holds a private key.

    python3 tools/check.py             check
    python3 tools/check.py --manifest  write MANIFEST.sha256 anew
"""
import hashlib, json, os, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")
LIST = re.compile(r"(?i)sha256sums(\.txt)?")
# The header alone is a string that every TLS library holds; a key has its bytes after it.
KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\\n|\s)+(?:[A-Za-z-]+: [^\n]*\n|\s)*[A-Za-z0-9+/=]{32}")


def files():
    for top in ("runs", "proofs", "readings"):
        for folder, _, names in os.walk(ROOT / top):
            for name in names:
                p = pathlib.Path(folder, name)
                yield p.relative_to(ROOT).as_posix(), p


def began_with(data, want):
    """Whether the file has that sum, or had it at the end of one of its lines."""
    h = hashlib.sha256()
    for line in data.splitlines(keepends=True) if b"\r" not in data else data.split(b"\n"):
        h.update(line if b"\r" not in data else line + b"\n")
        if h.hexdigest() == want:
            return True
    return hashlib.sha256(data).hexdigest() == want


def main():
    faults, data = [], {}
    sums = {}
    for name, p in files():
        raw = p.read_bytes()
        sums[name] = hashlib.sha256(raw).hexdigest()
        if KEY.search(raw):
            faults.append(f"{name}: holds a private key")
        if LIST.fullmatch(p.name):
            data[name] = raw
    if sys.argv[1:] == ["--manifest"]:
        (ROOT / "MANIFEST.sha256").write_text("".join(f"{s}  {n}\n" for n, s in sorted(sums.items())))
        print(f"MANIFEST.sha256: {len(sums)} files")
        return 0
    listed = {}
    for line in (ROOT / "MANIFEST.sha256").read_text().splitlines():
        m = LINE.fullmatch(line)
        if not m or m[2] in listed:
            faults.append(f"MANIFEST.sha256: {line[:120]!r} is no line of it, or a second one for its file")
            continue
        listed[m[2]] = m[1]
    faults += [f"{n}: not in MANIFEST.sha256" for n in sums.keys() - listed.keys()]
    faults += [f"{n}: in MANIFEST.sha256, and not here" for n in listed.keys() - sums.keys()]
    faults += [f"{n}: not the bytes MANIFEST.sha256 names" for n in sums.keys() & listed.keys() if sums[n] != listed[n]]

    away, named = json.loads((ROOT / "tools/not-kept.json").read_text()), 0
    for name, raw in data.items():
        record = pathlib.PurePosixPath(name).parent
        for line in raw.decode("utf-8", "replace").splitlines():
            m = LINE.fullmatch(line.rstrip("\r"))
            if not m:
                continue
            named += 1
            inner = m[2]
            if inner.startswith("/") and f"/{record.name}/" in inner:  # named by its path on the machine
                inner = inner.split(f"/{record.name}/", 1)[1]
            file = os.path.normpath(record / inner)
            told = away.get(file)
            if file in sums and began_with((ROOT / file).read_bytes(), m[1]):
                if told:
                    faults.append(f"{file}: as its list says; tools/not-kept.json says otherwise")
            elif not told:
                faults.append(f"{file}: {'other bytes than' if file in sums else 'not here, and'} its record's list names")
    for f in sorted(faults):
        print("FAULT", f)
    print(f"{len(sums)} files, {named} named by the records' own lists, {len(faults)} fault{'' if len(faults) == 1 else 's'}")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
