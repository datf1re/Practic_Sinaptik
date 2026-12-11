"""Reproduce the incident pilot as a local, aggregate-only calculation."""

import argparse
import hashlib
import io
import json
import re
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path


STAMP = re.compile(rb"(\d{4}-\d\d-\d\d)[ T]+(\d\d:\d\d:\d\d(?:\.\d+)?)")
EVENTS = (
    ("route", re.compile(rb"\bnetwork\b.*\broute change\b", re.I)),
    ("start", re.compile(rb"connect handshake get", re.I)),
    ("handshake_fail", re.compile(rb"handshake failed", re.I)),
    ("connect_fail", re.compile(rb"connect failed", re.I)),
    ("connected", re.compile(rb"\bstatus changed(?:\s+to)?[:\s]+connected\b", re.I)),
)
DNS = re.compile(rb"failed host lookup|no address associated|name or service not known|nodename nor servname", re.I)
TIMEOUT = re.compile(rb"time[ d-]*out|deadline exceeded|timeout", re.I)


def selected_entries(archive, stride):
    latest = {}
    for entry in archive.infolist():
        parts = entry.filename.split("/")
        if len(parts) != 3 or not parts[1].isdecimal() or not parts[2].endswith(".zip"):
            continue
        account = parts[1]
        previous = latest.get(account)
        if previous is None or (entry.date_time, entry.filename) > (previous.date_time, previous.filename):
            latest[account] = entry
    ordered = sorted(latest.items(), key=lambda item: (item[1].date_time, item[0]))
    return len(ordered), [entry for _, entry in ordered[::stride]]


def read_events(bundle, max_files):
    files = sorted(
        (entry for entry in bundle.infolist() if entry.filename.lower().endswith(".log")),
        key=lambda entry: (Path(entry.filename).name.strip(), entry.date_time),
        reverse=True,
    )[:max_files]
    events, seen = [], set()
    for entry in files:
        with bundle.open(entry) as source:
            for line in source:
                marker = next((name for name, pattern in EVENTS if pattern.search(line)), None)
                if marker is None:
                    continue
                stamp = STAMP.search(line[:85])
                if stamp is None:
                    continue
                digest = hashlib.blake2b(line.rstrip(), digest_size=16).digest()
                if digest in seen:
                    continue
                seen.add(digest)
                when = datetime.fromisoformat((stamp[1] + b" " + stamp[2]).decode("ascii"))
                if marker == "handshake_fail":
                    if DNS.search(line):
                        marker = "dns"
                    elif TIMEOUT.search(line):
                        marker = "timeout"
                events.append((when, marker))
    return sorted(events, key=lambda event: event[0]), bool(files)


def inspect_entry(archive, entry, max_files):
    if entry.file_size <= 48 * 1024 ** 2:
        with zipfile.ZipFile(io.BytesIO(archive.read(entry))) as bundle:
            return read_events(bundle, max_files)
    with archive.open(entry) as source, zipfile.ZipFile(source) as bundle:
        return read_events(bundle, max_files)


def count_attempts(events):
    active, last_route = None, None
    attempts = []
    for when, marker in events:
        if marker == "route":
            last_route = when
        elif marker == "start":
            active = (when, last_route is not None and (when - last_route).total_seconds() <= 60, set())
            attempts.append(active)
        elif active is not None and (when - active[0]).total_seconds() <= 120:
            active[2].add(marker)
    result = {"route_observed": Counter(), "route_not_observed": Counter()}
    for _, route, flags in attempts:
        group = result["route_observed" if route else "route_not_observed"]
        group["attempts"] += 1
        if "connect_fail" in flags and "connected" not in flags:
            group["failed"] += 1
            group["failed_with_dns"] += "dns" in flags
            group["failed_with_timeout"] += "timeout" in flags
        elif "connected" in flags and not flags.intersection({"connect_fail", "dns", "timeout", "handshake_fail"}):
            group["succeeded"] += 1
        else:
            group["unclassified"] += 1
    return result


def summarize(archive, stride, max_files):
    total, selected = selected_entries(archive, stride)
    coverage = Counter(accounts_available=total, bundles_selected=len(selected))
    groups = {"route_observed": Counter(), "route_not_observed": Counter()}
    for entry in selected:
        try:
            events, has_files = inspect_entry(archive, entry, max_files)
        except (zipfile.BadZipFile, RuntimeError, EOFError, ValueError):
            coverage["bundles_unreadable"] += 1
            continue
        coverage["bundles_with_app_files"] += has_files
        attempts = count_attempts(events)
        coverage["bundles_with_attempts"] += any(counts["attempts"] for counts in attempts.values())
        for label, counts in attempts.items():
            groups[label].update(counts)
    for counts in groups.values():
        if any(0 < counts[field] < 10 for field in ("succeeded", "unclassified")):
            # Keep the error rate without disclosing the split of the remaining outcomes.
            counts["succeeded"] = counts["unclassified"] = None
        if 0 < counts["failed"] < 10:
            counts["failed"] = counts["succeeded"] = counts["unclassified"] = None
        for field in ("failed_with_dns", "failed_with_timeout"):
            if 0 < counts[field] < 10 or (
                counts["failed"] is not None and 0 < counts["failed"] - counts[field] < 10
            ):
                counts[field] = None
    return {"coverage": coverage, "attempts": groups}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path("Сбои.json"))
    parser.add_argument("--stride", type=int, default=7)
    parser.add_argument("--app-files", type=int, default=3)
    args = parser.parse_args()
    if min(args.stride, args.app_files) < 1:
        parser.error("Sampling parameters must be positive.")
    try:
        with zipfile.ZipFile(args.db / "logs.zip") as archive:
            result = summarize(archive, args.stride, args.app_files)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        parser.exit(1, "Incident calculation failed. Check input files and output location.\n")


if __name__ == "__main__":
    main()
