#!/usr/bin/env python3
"""Semi-automatic maintenance of warp-endpoints.json (WarpOS endpoint table).

Published table schema (consumed by WarpOS PC + mobile, both validate it):
    {"version": int > 0, "updated_at": RFC3339,
     "endpoints": [{"ip": str, "port": int, "protocol": "awg" | "wg"}]}
At most 512 endpoints. IPs must sit in the 16 seed /24 segments shared by
both clients (the MASQUE segment 162.159.198.0/24 is deliberately excluded);
ports must be in the clients' WARP port whitelist (primary + extended,
mirrored from WarpOS PC src/warp.go allWarpPorts()).

Bookkeeping lives in warp-endpoints-state.json next to the table
(first_seen / last_seen / source / miss_streak per endpoint). It is NOT
part of the published table, so clients never see unknown fields.

Rotation policy (default): date-seeded deterministic candidate sampling
adds a bounded number of fresh endpoints per run; auto entries older than
MAX_AGE_DAYS are evicted oldest-first. Entries a human added by hand
(source == "manual", including table entries with no state record, which
are adopted as manual) are never auto-removed. Human edits always win:
deleting an entry from the table also drops its state record.

Probe-based removal is OPTIONAL and OFF by default. Rationale: without
valid WARP credentials there is no reliable liveness probe for these
endpoints -- a WireGuard handshake initiation to an anycast address with
an unknown peer key gets no response whether the endpoint is healthy or
not, ICMP is commonly filtered/rate-limited on Cloudflare anycast, and
the WARP ports are UDP so TCP connect proves nothing. Treating "no
response" as "dead" would evict healthy endpoints. The clients already
handshake-test every candidate before use, so a stale entry only costs
one short probe timeout. If a trustworthy probe ever exists, feed its
results via --probe-results and pass --enable-probe-removal; only then
are entries with >= PROBE_MISS_LIMIT consecutive misses removed.

Safety rails: whole-table validation before any write (invalid input or
output -> exit non-zero, nothing written); per-run additions capped and
total change ratio capped; version only increases, and only when the
endpoint set actually changes (idempotent: no change -> no write).

Stateless public mode (--emit-public / emit_public_table): derives the
published table purely from the committed base table plus the date, so
the existing scheduled pipeline can regenerate it every run with no
state file, no probing and no network. Time is cut into 2-day epochs;
each epoch contributes a date-seeded cohort of at most EPOCH_ADD fresh
entries and only the most recent WINDOW_EPOCHS cohorts are kept (a
sliding window: old cohorts fall out as epochs advance). Base entries
(manual / curated) are always retained verbatim and first. version is
base version + epoch index (monotonic in time), updated_at is the epoch
start date. Same base + same epoch -> byte-identical output, so running
it on the pipeline's 6-hour cadence is harmless; content only changes
when the epoch rolls (every other day). Any validation failure raises
and writes nothing, leaving the caller to isolate the failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone

# 16 seed /24 segments shared by PC + mobile, in priority order:
# deep-sampled segments first, then the measured 8.x segments, then the
# remaining official segments. Value = initial-table quota per segment.
SEGMENT_QUOTAS = {
    "162.159.193": 24,
    "162.159.204": 24,
    "8.35.211": 12,
    "8.39.125": 12,
    "8.39.204": 12,
    "8.39.214": 12,
    "8.34.70": 12,
    "8.34.146": 12,
    "8.6.112": 12,
    "8.47.69": 12,
    "162.159.192": 8,
    "162.159.195": 8,
    "188.114.96": 8,
    "188.114.97": 8,
    "188.114.98": 8,
    "188.114.99": 8,
}
SEGMENTS = list(SEGMENT_QUOTAS)
SEGMENT_TIER = {seg: i for i, seg in enumerate(SEGMENTS)}

PRIMARY_PORTS = [2408, 500, 1701, 4500]
# Extended ports mirrored from WarpOS PC src/warp.go extendedWarpPorts.
EXTENDED_PORTS = [
    854, 859, 864, 878, 880, 890, 891, 894, 903, 908,
    928, 934, 939, 942, 943, 945, 946, 955, 968, 987,
    988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843,
    2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279,
    5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
]
ALLOWED_PORTS = frozenset(PRIMARY_PORTS + EXTENDED_PORTS)
PROTOCOLS = ("awg", "wg")

MAX_ENDPOINTS = 512        # hard client-side cap
TARGET_SIZE = 256          # soft size the rotation maintains
MAX_ADD_PER_RUN = 32
MAX_CHANGE_RATIO = 0.25    # (added + removed) / current size per run
MAX_AGE_DAYS = 45          # auto entries older than this are evicted
PROBE_MISS_LIMIT = 3       # consecutive misses before probe removal

# Stateless public mode: 2-day epochs, one bounded cohort per epoch,
# sliding window of recent cohorts on top of the retained base table.
# Worst case size = len(base) + EPOCH_ADD * WINDOW_EPOCHS, additionally
# hard-capped at TARGET_SIZE; per-epoch churn is at most one cohort in
# plus one cohort out (<= 2 * EPOCH_ADD entries, well under
# MAX_CHANGE_RATIO of a full table).
EPOCH_ORIGIN = date(2026, 1, 1)
EPOCH_DAYS = 2
EPOCH_ADD = 16
WINDOW_EPOCHS = 4


def entry_key(entry):
    return f"{entry['protocol']}|{entry['ip']}:{entry['port']}"


def validate_entry(entry):
    """Return an error string, or None if the entry is publishable."""
    if not isinstance(entry, dict):
        return "entry is not an object"
    if set(entry) != {"ip", "port", "protocol"}:
        return f"entry keys must be exactly ip/port/protocol: {sorted(entry)}"
    ip = entry["ip"]
    if not isinstance(ip, str):
        return "ip is not a string"
    parts = ip.split(".")
    if len(parts) != 4 or any(not p.isdigit() for p in parts):
        return f"ip is not dotted IPv4: {ip!r}"
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return f"ip has leading zeros: {ip!r}"
    octets = [int(p) for p in parts]
    if any(o > 255 for o in octets):
        return f"ip octet out of range: {ip!r}"
    if octets[3] in (0, 255):
        return f"ip host octet must not be 0/255: {ip!r}"
    if ".".join(parts[:3]) not in SEGMENT_QUOTAS:
        return f"ip outside seed segments: {ip!r}"
    port = entry["port"]
    if not isinstance(port, int) or isinstance(port, bool):
        return f"port is not an integer: {port!r}"
    if port not in ALLOWED_PORTS:
        return f"port not in WARP whitelist: {port!r}"
    if entry["protocol"] not in PROTOCOLS:
        return f"protocol must be awg/wg: {entry['protocol']!r}"
    return None


def validate_table(table):
    """Return a list of error strings (empty = publishable)."""
    errors = []
    if not isinstance(table, dict):
        return ["table is not an object"]
    version = table.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
        errors.append(f"version must be int > 0: {version!r}")
    updated = table.get("updated_at")
    if not isinstance(updated, str):
        errors.append("updated_at missing")
    else:
        try:
            datetime.fromisoformat(updated.replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"updated_at not RFC3339: {updated!r}")
    endpoints = table.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        errors.append("endpoints must be a non-empty array")
        return errors
    if len(endpoints) > MAX_ENDPOINTS:
        errors.append(f"endpoints {len(endpoints)} > {MAX_ENDPOINTS}")
    seen = set()
    for entry in endpoints:
        err = validate_entry(entry)
        if err:
            errors.append(err)
            continue
        key = entry_key(entry)
        if key in seen:
            errors.append(f"duplicate endpoint: {key}")
        seen.add(key)
    return errors


def _host_octet(segment, index, taken):
    """Deterministic host octet in 2..254 for (segment, index)."""
    digest = hashlib.sha256(f"warp-endpoints:{segment}:{index}".encode())
    host = int.from_bytes(digest.digest()[:4], "big") % 253 + 2
    while host in taken:
        host = host % 253 + 2
    return host


def initial_endpoints():
    """First published table: deterministic quota sampling per segment.

    Host octets are sha256-derived (stable across runs/machines, no RNG
    state), ports rotate primary-heavy (2408 x3, 4500, 500, 1701, then
    repeat), protocols alternate awg/wg so both client scans get a full
    candidate set. Entries are ordered tier-first (deep + 8.x segments
    ahead) because clients consume the table front-first. These are
    sampled candidates, not measured endpoints: clients handshake-test
    every entry before use.
    """
    port_cycle = [2408, 2408, 2408, 4500, 500, 1701]
    entries = []
    for segment, quota in SEGMENT_QUOTAS.items():
        taken = set()
        for i in range(quota):
            host = _host_octet(segment, i, taken)
            taken.add(host)
            entries.append({
                "ip": f"{segment}.{host}",
                "port": port_cycle[i % len(port_cycle)],
                "protocol": PROTOCOLS[i % 2],
            })
    return entries


def candidate_pool(run_date, count):
    """Date-seeded deterministic fresh candidates, best segments first.

    Same date -> same pool (idempotent reruns, reviewable diffs). Segment
    choice is quota-weighted; ports are primary-heavy with an occasional
    extended port so port rotation is exercised over time.
    """
    seed = hashlib.sha256(f"warp-endpoints:{run_date.isoformat()}".encode())
    rng = random.Random(int.from_bytes(seed.digest()[:8], "big"))
    segments = list(SEGMENT_QUOTAS)
    weights = [SEGMENT_QUOTAS[s] for s in segments]
    pool, seen = [], set()
    attempts = 0
    while len(pool) < count and attempts < count * 50:
        attempts += 1
        segment = rng.choices(segments, weights=weights)[0]
        ip = f"{segment}.{rng.randint(2, 254)}"
        roll = rng.random()
        if roll < 0.60:
            port = 2408
        elif roll < 0.90:
            port = rng.choice([4500, 500, 1701])
        else:
            port = rng.choice(EXTENDED_PORTS)
        entry = {"ip": ip, "port": port, "protocol": rng.choice(PROTOCOLS)}
        key = entry_key(entry)
        if key not in seen:
            seen.add(key)
            pool.append(entry)
    return pool


def sort_endpoints(entries, state):
    def rank(entry):
        manual = state.get(entry_key(entry), {}).get("source") == "manual"
        segment = ".".join(entry["ip"].split(".")[:3])
        return (0 if manual else 1, SEGMENT_TIER[segment],
                entry["ip"], entry["port"], entry["protocol"])
    return sorted(entries, key=rank)


def rotate(table, state, run_date, probe_results=None,
           enable_probe_removal=False, max_add=MAX_ADD_PER_RUN):
    """One maintenance round. Returns (new_table, new_state, summary).

    Pure function: no I/O, no clock. version/updated_at are left to the
    caller; summary reports added/removed keys and whether the endpoint
    set changed.
    """
    entries = [dict(e) for e in table["endpoints"]]
    by_key = {entry_key(e): e for e in entries}
    state = {k: dict(v) for k, v in state.items() if k in by_key}
    # Human override: table entries without a state record were added by
    # hand; adopt them as manual so automation never removes them.
    for key in by_key:
        state.setdefault(key, {
            "first_seen": run_date.isoformat(),
            "last_seen": run_date.isoformat(),
            "source": "manual",
            "miss_streak": 0,
        })

    if probe_results:
        for key, ok in probe_results.items():
            if key in state:
                state[key]["miss_streak"] = (
                    0 if ok else state[key].get("miss_streak", 0) + 1)

    size = len(entries)
    change_budget = max(1, int(size * MAX_CHANGE_RATIO))

    def age_days(key):
        try:
            first = date.fromisoformat(state[key]["first_seen"])
        except (KeyError, ValueError):
            return 0
        return (run_date - first).days

    removable = []
    for key in by_key:
        if state[key].get("source") == "manual":
            continue
        if enable_probe_removal and \
                state[key].get("miss_streak", 0) >= PROBE_MISS_LIMIT:
            removable.append((0, -state[key]["miss_streak"], key))
        elif age_days(key) > MAX_AGE_DAYS:
            removable.append((1, -age_days(key), key))
    removable.sort()
    # Cap removals at half the change budget (and at the add cap) so a
    # same-age cohort reaching MAX_AGE_DAYS together rotates out over
    # several runs with fresh entries refilling the same run, instead of
    # removals consuming the whole budget and collapsing the table.
    removal_cap = min(MAX_ADD_PER_RUN, max(1, change_budget // 2))
    removed = [key for _, _, key in removable[:removal_cap]]

    room = max(0, TARGET_SIZE - (size - len(removed)))
    # Entries already added today count against today's budget, so a
    # same-day rerun (or a rerun on the --init day) adds nothing.
    added_today = sum(
        1 for r in state.values()
        if r.get("source") == "auto"
        and r.get("first_seen") == run_date.isoformat())
    add_budget = min(max_add - added_today, change_budget - len(removed),
                     room, MAX_ENDPOINTS - (size - len(removed)))
    added = []
    if add_budget > 0:
        for entry in candidate_pool(run_date, add_budget * 4):
            if len(added) >= add_budget:
                break
            if entry_key(entry) not in by_key:
                added.append(entry)

    for key in removed:
        del by_key[key]
        del state[key]
    for entry in added:
        key = entry_key(entry)
        by_key[key] = entry
        state[key] = {
            "first_seen": run_date.isoformat(),
            "last_seen": run_date.isoformat(),
            "source": "auto",
            "miss_streak": 0,
        }
    # Only stamp last_seen when something actually changed, so a no-op
    # rerun leaves both files byte-identical (idempotent, no daily commit
    # churn from bookkeeping alone).
    if added or removed or probe_results:
        for key in by_key:
            state[key]["last_seen"] = run_date.isoformat()

    new_table = dict(table)
    new_table["endpoints"] = sort_endpoints(list(by_key.values()), state)
    summary = {
        "added": [entry_key(e) for e in added],
        "removed": removed,
        "changed": bool(added or removed),
        "size_before": size,
        "size_after": len(by_key),
    }
    return new_table, state, summary


def epoch_index(day):
    """2-day epoch number for a date (negative before the origin)."""
    return (day - EPOCH_ORIGIN).days // EPOCH_DAYS


def epoch_start(index):
    """First date of an epoch."""
    return EPOCH_ORIGIN + timedelta(days=index * EPOCH_DAYS)


def epoch_cohort(base_keys, index, taken):
    """One epoch's fresh entries: date-seeded, bounded, deduped.

    Candidates come from candidate_pool seeded by the epoch start date,
    skipping anything already in the base table or already taken by a
    newer cohort in the window.
    """
    cohort = []
    for entry in candidate_pool(epoch_start(index), EPOCH_ADD * 8):
        if len(cohort) >= EPOCH_ADD:
            break
        key = entry_key(entry)
        if key not in base_keys and key not in taken:
            taken.add(key)
            cohort.append(entry)
    return cohort


def build_public_table(base_table, today):
    """Stateless published table for `today` from the base table.

    Pure function: no I/O, no clock, no network. Raises ValueError if
    the base table or the derived table fails whole-table validation.
    Returns (table, summary).
    """
    errors = validate_table(base_table)
    if errors:
        raise ValueError("base table invalid: " + "; ".join(errors))
    base_entries = [dict(e) for e in base_table["endpoints"]]
    base_keys = {entry_key(e) for e in base_entries}
    index = epoch_index(today)
    room = max(0, TARGET_SIZE - len(base_entries))
    taken = set()
    cohorts = []
    # Newest cohort first so fresh entries sit ahead of older ones;
    # cohorts older than the window are simply not generated, which is
    # what evicts them as epochs advance.
    for offset in range(WINDOW_EPOCHS):
        cohorts.append(epoch_cohort(base_keys, index - offset, taken))
    rotation = [e for cohort in cohorts for e in cohort][:room]
    table = {
        "version": base_table["version"] + index,
        "updated_at": epoch_start(index).isoformat() + "T00:00:00Z",
        "endpoints": base_entries + rotation,
    }
    errors = validate_table(table)
    if errors:
        raise ValueError("public table invalid: " + "; ".join(errors))
    # Rotation never pushes the total past TARGET_SIZE; a base table
    # already larger than that is emitted as-is (rotation room 0)
    # rather than failing the publish -- base retention wins.
    summary = {
        "epoch": index,
        "epoch_start": epoch_start(index).isoformat(),
        "version": table["version"],
        "base_size": len(base_entries),
        "rotation_size": len(rotation),
        "size": len(table["endpoints"]),
        "cohort_sizes": [len(c) for c in cohorts],
    }
    return table, summary


def emit_public_table(base_path, out_path, today):
    """Write the stateless public table; raise (write nothing) on error.

    The caller (scheduled pipeline) isolates failures: a bad base table
    must never block the rest of the publish.
    """
    base_table = _load_json(base_path)
    table, summary = build_public_table(base_table, today)
    directory = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(directory, exist_ok=True)
    _atomic_write_json(out_path, table)
    return summary


def _atomic_write_json(path, payload):
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--table", default="warp-endpoints.json")
    parser.add_argument("--state", default="warp-endpoints-state.json")
    parser.add_argument("--date", help="run date YYYY-MM-DD (default: today UTC)")
    parser.add_argument("--now", help="updated_at RFC3339 (default: now UTC)")
    parser.add_argument("--init", action="store_true",
                        help="create the first table (version 1) + state")
    parser.add_argument("--probe-results",
                        help="JSON file {endpoint_key: bool} from a probe")
    parser.add_argument("--enable-probe-removal", action="store_true",
                        help="remove entries with >=3 consecutive probe "
                             "misses (default off; see module docstring)")
    parser.add_argument("--max-add", type=int, default=MAX_ADD_PER_RUN)
    parser.add_argument("--emit-public", metavar="PATH",
                        help="stateless mode: derive the published table "
                             "from --table (base) + --date and write it "
                             "to PATH; no state file, no probing")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    run_date = (date.fromisoformat(args.date) if args.date
                else datetime.now(timezone.utc).date())
    now = args.now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if args.emit_public:
        try:
            if args.dry_run:
                _, summary = build_public_table(
                    _load_json(args.table), run_date)
            else:
                summary = emit_public_table(args.table, args.emit_public,
                                            run_date)
        except (OSError, ValueError) as exc:
            print(f"emit-public failed, nothing written: {exc}",
                  file=sys.stderr)
            return 1
        print(json.dumps({"emit_public": args.emit_public, **summary},
                         ensure_ascii=False))
        return 0

    if args.init:
        if os.path.exists(args.table):
            print(f"refusing --init: {args.table} already exists",
                  file=sys.stderr)
            return 2
        entries = initial_endpoints()
        table = {"version": 1, "updated_at": now, "endpoints": entries}
        # Stagger first_seen deterministically across the age window so
        # the initial cohort does not all hit MAX_AGE_DAYS on one day.
        state = {}
        for i, entry in enumerate(entries):
            first = run_date - timedelta(days=i % MAX_AGE_DAYS)
            state[entry_key(entry)] = {
                "first_seen": first.isoformat(),
                "last_seen": run_date.isoformat(),
                "source": "auto",
                "miss_streak": 0,
            }
        errors = validate_table(table)
        if errors:
            print("initial table invalid: " + "; ".join(errors),
                  file=sys.stderr)
            return 1
        if not args.dry_run:
            _atomic_write_json(args.table, table)
            _atomic_write_json(args.state, state)
        print(json.dumps({"init": True, "version": 1,
                          "size": len(entries)}, ensure_ascii=False))
        return 0

    table = _load_json(args.table)
    errors = validate_table(table)
    if errors:
        print("existing table invalid, not touching it: "
              + "; ".join(errors), file=sys.stderr)
        return 1
    state = _load_json(args.state) if os.path.exists(args.state) else {}
    probe_results = (_load_json(args.probe_results)
                     if args.probe_results else None)

    new_table, new_state, summary = rotate(
        table, state, run_date, probe_results=probe_results,
        enable_probe_removal=args.enable_probe_removal,
        max_add=args.max_add)
    if not summary["changed"] and new_state == state:
        print(json.dumps({"changed": False, **summary}, ensure_ascii=False))
        return 0
    if summary["changed"]:
        new_table["version"] = table["version"] + 1
        new_table["updated_at"] = now
    errors = validate_table(new_table)
    if errors:
        print("rotated table invalid, not writing: " + "; ".join(errors),
              file=sys.stderr)
        return 1
    if not args.dry_run:
        if summary["changed"]:
            _atomic_write_json(args.table, new_table)
        _atomic_write_json(args.state, new_state)
    print(json.dumps({"changed": summary["changed"],
                      "version": new_table["version"], **summary},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
