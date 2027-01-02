"""Offline comparison of 9281 HIST-001 text dumps for the issue5 save.

Usage: python compare_hist001.py A B [--control V ...] [--raw]

Print JSON Lines. --raw includes every differing physical line, including its
line ending, as base64. Byte identity is the only zero exit. Differences return
1, malformed or ambiguous evidence returns 2. No release-gate integration.
"""
import argparse
from base64 import b64encode
from dataclasses import dataclass
from hashlib import sha256
from itertools import zip_longest
import json
from pathlib import Path
import re
import sys

PLANETS = (199, 279, 289, 297, 362, 410, 459)
COUNTRY = 16777233
FACTION = 20
TABLES = (b"pop_groups", b"pop_jobs", b"colony", b"country", b"pop_factions")
RANDOM = ("synced_random_seed", "synced_random_count", "random_seed", "random_count")
HEADER = re.compile(rb"\t([0-9]+)=(none)?\r?\n")
TOP = re.compile(rb"[a-zA-Z_]\w*=")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def one(items, name):
    values = list(items)
    require(len(values) == 1, f"expected exactly one {name}, found {len(values)}")
    return values[0]


def field(body, key, depth=2):
    prefix = b"\t" * depth + key + b"="
    return one(re.findall(rb"(?m)^" + prefix + rb"([^\r\n]+)\r?$", body), key)


def block(body, key, depth=2, optional=False):
    indent = b"\t" * depth
    header = indent + key + b"="
    starts = list(re.finditer(rb"(?m)^" + header + rb"\r?\n" + indent + rb"\{\r?\n", body))
    if optional and not starts and header not in body:
        return b""
    start = one(starts, key).end()
    end = body.find(b"\n" + indent + b"}", start - 1)
    require(end >= start - 1, f"unterminated {key}")
    return body[start:end + 1]


def numbers(body):
    return list(map(int, body.split()))


def records(stream, meta):
    """Read tab-indented debug_dumpgamestate records, keeping one record in memory."""
    tables, ids = set(), set()
    table = None
    it = enumerate(stream, 1)
    for n, line in it:
        if line.startswith((b"date=", b"tick=", b"version=")):
            key, value = line.rstrip().split(b"=", 1)
            require(key not in meta, f"duplicate {key} at {n}")
            meta[key] = value
        if TOP.match(line):
            require(table not in TABLES, f"unclosed table {table} before {n}")
            table = line.split(b"=", 1)[0]
            if table in TABLES:
                require(table not in tables, f"duplicate table {table} at {n}")
                tables.add(table)
                ids.clear()
                require(next(it, (0, b""))[1].rstrip() == b"{", f"invalid {table} at {n}")
            continue
        if table not in TABLES:
            continue
        if line.rstrip() == b"}":
            table = None
            continue
        match = HEADER.fullmatch(line)
        if not match:
            continue
        handle = int(match[1])
        require(handle not in ids, f"duplicate {table} ID {handle} at {n}")
        ids.add(handle)
        if match[2]:
            continue
        require(next(it, (0, b""))[1].rstrip() == b"\t{", f"invalid record at {n}")
        body = bytearray()
        for _, row in it:
            if row in (b"\t}\n", b"\t}\r\n"):
                break
            if HEADER.fullmatch(row):
                raise ValueError(f"unclosed record {table} at {n}")
            body.extend(row)
        else:
            raise ValueError(f"truncated record {table} at {n}")
        yield table, handle, n, bytes(body)
    require(tables == set(TABLES), f"missing tables {set(TABLES) - tables}")
    require(table not in TABLES, f"unterminated table {table}")
    require(set(meta) == {b"version", b"date", b"tick"}, "missing version/date/tick")
    require(meta[b"version"] == b'"Corona Borealis v4.6.2"', "expected a 4.6.2 text dump")
    require(re.fullmatch(rb'"\d+\.\d+\.\d+"', meta[b"date"]) and re.fullmatch(rb"\d", meta[b"tick"]),
            "invalid date/tick")


@dataclass
class Snapshot:
    meta: dict
    planets: dict
    aligned: dict
    ai: dict
    faction: list


def read(stream, planets=PLANETS):
    """Resolve identities by planet + species + category, never by line position."""
    meta, groups, colonies, jobs, factions, countries = {}, {}, {}, {}, {}, {}
    allocations = {}
    colony_refs, job_refs = {}, {}
    for table, h, line, body in records(stream, meta):
        if table == b"pop_groups" and b"\t\t\tspecies=2656" in body:
            key = block(body, b"key")
            if field(key, b"species", 3) != b"2656" or field(key, b"category", 3) != b'"civilian"':
                continue
            p = int(field(body, b"planet"))
            if p in planets:
                require(p not in groups, f"ambiguous civilian on planet {p} at {line}")
                groups[p] = h, line, body
        elif table == b"pop_jobs":
            for ref in re.findall(rb"(?m)^\t{4}pop_group=(\d+)\r?$", body):
                allocations.setdefault(int(ref), []).append(h)
            # A nested modifier can have its own type. Only the job's direct
            # field identifies it, and conflicting direct fields are ambiguous.
            if b'type="civilian"' not in body:
                continue
            types = re.findall(rb"(?m)^\t\ttype=([^\r\n]*)\r?$", body)
            if b'"civilian"' in types:
                require(len(types) == 1, f"ambiguous job type at {line}")
                p = int(field(body, b"planet"))
                if p in planets:
                    require(p not in jobs, f"ambiguous civilian job on {p} at {line}")
                    jobs[p] = h, line, body
        elif table == b"colony":
            refs = block(body, b"pop_groups", optional=True)
            for ref in numbers(refs):
                colony_refs.setdefault(ref, []).append(h)
            for ref in numbers(block(body, b"pop_jobs", optional=True)):
                job_refs.setdefault(ref, []).append(h)
            if h in planets:
                colonies[h] = line, body
        elif table == b"country" and h == COUNTRY:
            countries[h] = body
        elif table == b"pop_factions" and h == FACTION:
            factions[h] = body
    require(COUNTRY in countries and FACTION in factions, "missing country or faction")
    owned = numbers(block(countries[COUNTRY], b"owned_planets"))
    ai = block(countries[COUNTRY], b"ai")
    rng = {k: int(field(ai, k.encode(), 3)) for k in RANDOM}
    require(int(field(factions[FACTION], b"country")) == COUNTRY, "wrong faction owner")
    members = numbers(block(factions[FACTION], b"members"))
    require(len(members) == len(set(members)), "duplicate faction member")
    view, aligned = {}, {}
    for p in planets:
        require(p in groups and p in jobs and p in colonies, f"missing group, job or colony on {p}")
        h, gl, group = groups[p]
        j, jl, job = jobs[p]
        cl, colony = colonies[p]
        require(owned.count(p) == 1, f"planet {p} missing or duplicated in ownership")
        require(job_refs.get(j) == [p], f"bad job reference on {p}")
        require(colony_refs.get(h) == [p], f"bad colony reference to group {h} on {p}")
        require(allocations.get(h) == [j], f"bad job allocation for group {h} on {p}")
        allocation = block(job, b"pop_groups")
        require(int(field(allocation, b"pop_group", 4)) == h, f"wrong group in job {j}")
        objects = numbers(block(block(group, b"factions"), b"objects", 3, optional=True))
        require(objects.count(FACTION) == members.count(h), f"bad faction membership of {h}")
        ref = str(h).encode()
        typed_ref = b"\t\t\t\tpop_group=" + ref
        refs = block(colony, b"pop_groups")
        token = re.compile(rb"(?<!\S)" + ref + rb"(?!\S)")
        # Replace one token, only within the appropriate typed list. Do not
        # normalize any other field or reorder a list to force a match.
        def replace_list(original, fragment, replacement):
            require(original.count(fragment) == 1, f"ambiguous reference block on {p}")
            return original.replace(fragment, replacement, 1)
        aligned[p] = {
            "group": group,
            "job": replace_list(job, allocation, allocation.replace(typed_ref, b"\t\t\t\tpop_group=@")),
            "colony": replace_list(colony, refs, token.sub(b"@", refs, count=1)),
        }
        view[p] = dict(handle=h, job=j, lines=[gl, jl, cl], faction_index=members.index(h) + 1 if h in members else None,
                       amount=field(allocation, b"amount", 4).decode(), size=field(group, b"size").decode(),
                       power=field(group, b"power").decode(), stability=field(colony, b"stability").decode())
    return Snapshot({k.decode(): v.decode() for k, v in meta.items()}, view, aligned, rng, members)


def raw_diff(left, right, emit=None):
    hashes = [sha256(), sha256()]
    count = 0
    with left.open("rb") as a, right.open("rb") as b:
        for n, (x, y) in enumerate(zip_longest(a, b), 1):
            hashes[0].update(x or b"")
            hashes[1].update(y or b"")
            if x != y:
                count += 1
                if emit:
                    emit(n, x, y)
    return dict(raw_line_differences=count, sha256=[d.hexdigest() for d in hashes])


def compare(a, b):
    require(a.meta == b.meta, f"version/date/tick mismatch {a.meta} vs {b.meta}")
    changes = {}
    for p, left in a.aligned.items():
        changed = [k for k in left if left[k] != b.aligned[p][k]]
        fields = {k: [v, b.planets[p][k]] for k, v in a.planets[p].items()
                  if k != "lines" and v != b.planets[p][k]}
        if changed or fields:
            changes[p] = dict(changed_records=changed, fields=fields)
    return dict(planets=changes, ai={k: [a.ai[k], b.ai[k]] for k in RANDOM if a.ai[k] != b.ai[k]},
                faction_members_equal=a.faction == b.faction)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--control", type=Path, action="append", default=[], help="compare B to each control")
    parser.add_argument("--raw", action="store_true", help="emit all raw line differences as JSONL")
    args = parser.parse_args(argv)
    status = 0
    for left, right in [(args.left, args.right), *((args.right, x) for x in args.control)]:
        def emit(n, x, y):
            print(json.dumps(dict(line=n, base64=[b64encode(s).decode() if s is not None else None for s in (x, y)])))
        try:
            print(json.dumps(dict(pair=[str(left), str(right)])))
            raw = raw_diff(left, right, emit if args.raw else None)
            print(json.dumps(raw))
            status = max(status, int(raw["raw_line_differences"] != 0))
            with left.open("rb") as a, right.open("rb") as b:
                first, second = read(a), read(b)
            print(json.dumps(dict(meta=first.meta, left=first.planets, right=second.planets,
                                  left_ai=first.ai, right_ai=second.ai, differences=compare(first, second))))
        except (OSError, ValueError) as exc:
            print(f"Invalid evidence: {exc}", file=sys.stderr)
            status = 2
    return status


if __name__ == "__main__":
    sys.exit(main())
