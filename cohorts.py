"""Reproduce the cohort aggregates from a local Synaptik data directory."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median


DAY = 86400
START = "2026-07-01"
END = "2026-09-01"
MIN_CELL = 10


def seconds(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return int(stamp.timestamp())


def rows(db, table):
    name = table + ".csv"
    with (db / "db_structure" / name).open(encoding="utf-8-sig") as source:
        fields = source.readline().strip().split(";")
    with (db / name).open(encoding="utf-8-sig", newline="") as source:
        for record in csv.reader(source, delimiter=";"):
            if len(record) != len(fields):
                raise ValueError("Unexpected row width")
            yield dict(zip(fields, record))


def accounts(db):
    users = {}
    for row in rows(db, "users"):
        stamp = row["created_at"]
        if row["role"] == "client" and START <= stamp[:10] < END:
            users[row["id"].encode()] = (stamp[:7], seconds(stamp))
    return users


def orders_and_activations(db, users):
    orders = {}
    first_order = {}
    for row in rows(db, "orders"):
        user = row["user_id"].encode()
        if user not in users or float(row["amount"]) <= 0:
            continue
        order = row["id"]
        trial = row["trial"] == "t"
        paid = row["status"] == "paid"
        orders[order] = (user, row["product_id"], trial, paid)
        age = seconds(row["created_at"]) - users[user][1]
        if not trial and 0 <= age < 14 * DAY:
            previous = first_order.get(user)
            if previous is None or (age, order) < previous:
                first_order[user] = age, order
    completed = {
        row["order_id"] for row in rows(db, "transactions")
        if row["order_id"] in orders and row["status"] == "completed"
    }
    paid_ages, trial_ages, verified_orders = {}, {}, {}
    for row in rows(db, "subscribe"):
        order = row["order_id"]
        if order not in completed:
            continue
        user, product, trial, is_paid = orders[order]
        if not is_paid or (user, product) != (row["user_id"].encode(), row["product_id"]):
            continue
        age = seconds(row["created_at"]) - users[user][1]
        if age < 0:
            continue
        target = trial_ages if trial else paid_ages
        target[user] = min(age, target.get(user, age))
        verified_orders[order] = min(age, verified_orders.get(order, age))
    return paid_ages, trial_ages, first_order, verified_orders


def early_connections(db, users):
    first = {}
    days = set()
    for path in sorted(db.glob("user_connection_logs_*.csv")):
        with path.open("rb") as source:
            if source.readline().lstrip(b"\xef\xbb\xbf").rstrip() != (
                b"id;user_id;node_id;subscribe_id;created_at"
            ):
                raise ValueError("Unexpected connection table header")
            for line in source:
                _, user, _, subscription, stamp = line.rstrip().split(b";", 4)
                if subscription or user not in users or not b"2026-07-01" <= stamp[:10] < b"2026-09-08":
                    continue
                age = seconds(stamp.decode("ascii")) - users[user][1]
                if 0 <= age < 7 * DAY:
                    first[user] = min(age, first.get(user, age))
                    days.add((user, stamp[:10]))
    return first, days


def ad_days(db, days):
    counts = Counter()
    with (db / "adv_view_history.csv").open("rb") as source:
        for line in source:
            _, user, stamp = line.split(b";", 2)
            key = user, stamp[:10]
            if key in days:
                counts[key] += 1
    return counts


def shared_trials(db, users, trial):
    devices = defaultdict(set)
    for row in rows(db, "devices"):
        user = row["user_id"].encode()
        if user not in trial or trial[user] >= 7 * DAY:
            continue
        device = row["device_identifier"].strip()
        if device.lower() not in {"", "unknown", "null", "none", "0"}:
            devices[row["client_type"], device].add(user)

    linked, shared, small_shared, near = set(), set(), set(), set()
    for group in devices.values():
        linked.update(group)
        if len(group) < 2:
            continue
        shared.update(group)
        if len(group) <= 5:
            small_shared.update(group)
        ordered = sorted(group, key=lambda u: users[u][1] + trial[u])
        for before, after in zip(ordered, ordered[1:]):
            gap = users[after][1] + trial[after] - users[before][1] - trial[before]
            if 2 * DAY <= gap <= 4 * DAY and trial[after] < DAY:
                near.add(after)
    # Keep independently published cells large and avoid exposing their small complements.
    return linked, shared, small_shared, near


def published(n, total):
    return None if 0 < n < MIN_CELL or 0 < total - n < MIN_CELL else n


def summarize(users, paid, trial, free, days, ads, shared, first_order, verified):
    months = {month: defaultdict(Counter) for month in ("2026-07", "2026-08")}
    paid_after_free = defaultdict(list)
    linked, overlap, small, near = shared
    never = float("inf")
    for user, (month, _) in users.items():
        counts = months[month]
        buy, try_age = paid.get(user, never), trial.get(user, never)
        counts["registration"]["accounts"] += 1
        counts["registration"]["free_connection_7d"] += user in free
        counts["registration"]["trial_7d"] += try_age < 7 * DAY
        counts["registration"]["paid_7d"] += buy < 7 * DAY
        counts["registration"]["paid_28d"] += buy < 28 * DAY
        if buy < 28 * DAY:
            buyers = counts["buyers_28d"]
            buyers["accounts"] += 1
            buyers["prior_trial"] += try_age < buy
            if user in free and free[user] < buy:
                paid_after_free[month].append((buy - free[user]) / DAY)
        if buy >= 7 * DAY:
            segment = "trial" if try_age < 7 * DAY else "free_proxy" if user in free else "neither"
            counts[segment]["accounts"] += 1
            counts[segment]["paid_days_7_to_28"] += buy < 28 * DAY
        if try_age < 7 * DAY:
            trials = counts["trials_7d"]
            trials["accounts"] += 1
            trials["known_device"] += user in linked
            trials["shared_device"] += user in overlap
            trials["shared_small_device"] += user in small
            trials["near_prior_trial_on_same_device"] += user in near
        if user in first_order:
            start, order = first_order[user]
            checkouts = counts["first_checkout_14d"]
            checkouts["accounts"] += 1
            checkouts["same_order_activated_24h"] += start <= verified.get(order, never) < start + DAY
            checkouts["same_order_activated_7d"] += start <= verified.get(order, never) < start + 7 * DAY
            checkouts["any_paid_7d_after_order"] += start <= buy < start + 7 * DAY
    for user, date in days:
        bucket = months[users[user][0]]["free_connection_days_7d"]
        bucket["account_days"] += 1
        bucket["same_calendar_day_with_ads"] += ads[user, date] > 0
        bucket["same_calendar_day_with_5plus_ads"] += ads[user, date] >= 5

    result = {}
    for month, sections in months.items():
        result[month] = {}
        lags = sorted(paid_after_free[month])
        if len(lags) >= MIN_CELL:
            result[month]["early_free_to_purchase"] = {
                "accounts": len(lags),
                "median_days": round(median(lags), 2),
                "p75_days": round(lags[(len(lags) - 1) * 3 // 4], 2),
            }
        for name, counts in sections.items():
            total = counts.get("accounts", counts.get("account_days", 0))
            if total < MIN_CELL:
                result[month][name] = None
                continue
            cells = {key: published(value, total) for key, value in counts.items()}
            if name == "first_checkout_14d":
                # The two cumulative cells can reveal a tiny interval by subtraction.
                a = counts["same_order_activated_24h"]
                b = counts["same_order_activated_7d"]
                if 0 < b - a < MIN_CELL:
                    cells["same_order_activated_24h"] = None
                if abs(counts["any_paid_7d_after_order"] - b) < MIN_CELL:
                    cells["any_paid_7d_after_order"] = None
            result[month][name] = cells
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path("Когорты.json"))
    args = parser.parse_args()
    try:
        users = accounts(args.db)
        paid, trial, first_order, verified = orders_and_activations(args.db, users)
        free, days = early_connections(args.db, users)
        ads = ad_days(args.db, days)
        shared = shared_trials(args.db, users, trial)
        result = summarize(users, paid, trial, free, days, ads, shared, first_order, verified)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, csv.Error):
        parser.exit(1, "Cohort calculation failed. Check input files and output location.\n")


if __name__ == "__main__":
    main()
