#!/usr/bin/env python3
"""Evaluate the shipped checkpoint expressions with Logic Apps-like value types."""
import glob
import json
import os
import re
import sys
from datetime import datetime, timedelta

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = [os.path.join(REPO, "azuredeploy.json")] + sorted(glob.glob(os.path.join(REPO, "Playbooks", "SOCRadar-Alarm-Import", "azuredeploy.json")))
TOKEN = re.compile(r"\s*(?:(?P<str>'(?:[^']|'')*')|(?P<num>-?\d+)|(?P<name>[A-Za-z_]\w*)|(?P<op>\?\[|[(),\]]))")
EPOCH = datetime(1970, 1, 1)


def actions_of(path):
    template = json.load(open(path, encoding="utf-8"))
    resource = next(r for r in template["resources"] if r.get("type") == "Microsoft.Logic/workflows" and "Determine_Lookback" in r["properties"]["definition"]["actions"])
    return resource["properties"]["definition"]["actions"]


def evaluate(text, now, checkpoint, params, capped=False, capture=None, lookback=None, write_failed=False):
    text = text.strip()
    interpolated = text.startswith("@{") and text.endswith("}")
    if interpolated:
        text = text[2:-1]
    elif text.startswith("@"):
        text = text[1:]
    tokens, pos = [], 0
    while pos < len(text):
        match = TOKEN.match(text, pos)
        if not match:
            raise ValueError(f"cannot parse at {text[pos:pos + 40]!r}")
        tokens.append((match.lastgroup, match.group(match.lastgroup)))
        pos = match.end()
    cursor = [0]

    def peek():
        return tokens[cursor[0]] if cursor[0] < len(tokens) else (None, None)

    def take():
        token = peek()
        cursor[0] += 1
        return token

    def parse():
        kind, value = take()
        if kind == "str":
            literal = value[1:-1].replace("''", "'")
            node = lambda: literal
        elif kind == "num":
            node = lambda: int(value)
        elif kind == "name" and value in ("true", "false"):
            node = lambda: value == "true"
        elif kind == "name":
            if take() != ("op", "("):
                raise ValueError(f"expected ( after {value}")
            args = []
            if peek() != ("op", ")"):
                while True:
                    args.append(parse())
                    if peek() == ("op", ","):
                        take()
                        continue
                    break
            if take() != ("op", ")"):
                raise ValueError("expected )")
            if value == "if":
                node = lambda: args[1]() if boolean(args[0](), "if") else args[2]()
            else:
                node = lambda: call(value, [arg() for arg in args])
        else:
            raise ValueError(f"bad token {kind}:{value}")
        while peek() == ("op", "?["):
            take()
            key = parse()
            take()
            prior = node
            node = lambda prior=prior, key=key: (prior() or {}).get(key()) if isinstance(prior(), dict) else None
        return node

    def boolean(value, name):
        if not isinstance(value, bool):
            raise TypeError(f"{name} expects boolean, got {type(value).__name__}: {value!r}")
        return value

    def call(name, args):
        if name == "if":
            return args[1] if boolean(args[0], "if") else args[2]
        if name == "body":
            return checkpoint if args[0] == "Read_Checkpoint" else {}
        if name == "parameters":
            return params[args[0]]
        if name == "variables":
            return capped if args[0] == "capped" else write_failed if args[0] == "alarm_write_failed" else None
        if name == "outputs":
            return {"Capture_Run_Start": capture, "Determine_Lookback": lookback}[args[0]]
        if name == "utcNow":
            return now
        if name == "coalesce":
            return next((x for x in args if x is not None), None)
        if name == "empty":
            return args[0] is None or args[0] == "" or args[0] == [] or args[0] == {}
        if name in ("and", "or"):
            vals = [boolean(x, name) for x in args]
            return all(vals) if name == "and" else any(vals)
        if name == "not":
            return not boolean(args[0], name)
        if name == "equals":
            return args[0] == args[1]
        if name == "greaterOrEquals": return args[0] >= args[1]
        if name == "greater": return args[0] > args[1]
        if name == "less": return args[0] < args[1]
        if name == "string":
            return "" if args[0] is None else str(args[0])
        if name == "toLower":
            if not isinstance(args[0], str):
                raise TypeError("toLower expects string")
            return args[0].lower()
        if name == "min": return min(args)
        if name == "max": return max(args)
        if name == "add": return args[0] + args[1]
        if name == "sub": return args[0] - args[1]
        if name == "mul": return args[0] * args[1]
        if name == "div": return args[0] // args[1]
        if name == "ticks":
            dt = args[0] if isinstance(args[0], datetime) else datetime.fromisoformat(re.sub(r"\.(\d{6})\d+(?=Z$)", r".\1", args[0]).replace("Z", "+00:00")).replace(tzinfo=None)
            delta = dt - datetime(1, 1, 1)
            return delta.days * 864000000000 + delta.seconds * 10000000 + delta.microseconds * 10
        if name == "formatDateTime": return args[0].strftime("%Y-%m-%d")
        if name == "concat": return "".join(str(x) for x in args)
        if name == "addMinutes": return args[0] + timedelta(minutes=args[1])
        raise ValueError(f"unsupported function {name}")

    node = parse()
    if cursor[0] != len(tokens):
        raise ValueError("trailing expression tokens")
    value = node()
    return (iso(value) if isinstance(value, datetime) else str(value)) if interpolated else value


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


def start_from_epoch(epoch):
    return EPOCH + timedelta(seconds=epoch)


def main():
    failed = []
    for path in FILES:
        actions = actions_of(path)
        look_expr = actions["Determine_Lookback"]["inputs"]
        epoch_expr = actions["Calculate_Epoch_Start"]["inputs"]
        write = actions["Pagination_Loop"]["actions"]["For_Each_Alarm"]["actions"] if False else None
        # Walk nested action maps to find the completion checkpoint.
        def find(node, name):
            if name in node: return node[name]
            for action in node.values():
                if isinstance(action, dict):
                    for key in ("actions", "else", "default"):
                        child = action.get(key)
                        if isinstance(child, dict):
                            hit = find(child.get("actions", child), name)
                            if hit: return hit
            return None
        write = find(actions, "Write_Checkpoint")
        body = write["inputs"]["body"]
        last_expr, capped_expr = body["LastRunUtc"], body["Capped"]
        params = {"InitialLookbackMinutes": 600, "PollingIntervalMinutes": 5}
        checkpoint = {}
        now = datetime(2026, 12, 27, 8, 50)
        prev_start = None
        rows = []
        # 08:50 capped, repeated capped runs across 09:00, finish at 09:20, then normal.
        for clock, capped in ((now, True), (now + timedelta(minutes=5), True),
                              (datetime(2026, 12, 27, 9, 0), True),
                              (datetime(2026, 12, 27, 9, 5), True),
                              (datetime(2026, 12, 27, 9, 20), False),
                              (datetime(2026, 12, 27, 9, 25), False)):
            span = evaluate(look_expr, clock, checkpoint, params)
            begin = start_from_epoch(evaluate(epoch_expr, clock, checkpoint, params, lookback=span))
            if prev_start is not None and capped and begin > prev_start:
                failed.append(f"{path}: window moved forward during capped buildup {prev_start} -> {begin}")
            capture = clock
            stored_last = evaluate(last_expr, clock, checkpoint, params, capped=capped, capture=capture, lookback=span)
            stored_cap = evaluate(capped_expr, clock, checkpoint, params, capped=capped, capture=capture, lookback=span)
            rows.append((clock.strftime("%H:%M"), capped, begin, stored_last, span, stored_cap))
            prev_start = begin if capped else None
            checkpoint = {"LastRunUtc": iso(stored_last) if isinstance(stored_last, datetime) else stored_last, "Capped": stored_cap}
        if rows[2][4] < 7200: failed.append(f"{path}: capped daily scan did not reach 7200m")
        if rows[4][4] < 7200: failed.append(f"{path}: first completed post-09 run did not scan 7200m")
        if rows[5][4] >= 7200: failed.append(f"{path}: daily scan repeated on same day")
        if rows[0][5] is not True: failed.append(f"{path}: Capped was not stored as a boolean")

        # A long capped backlog must not accumulate the 15-minute normal-run cushion.
        first = datetime(2026, 12, 27, 12, 50)
        checkpoint = {"LastRunUtc": iso(first - timedelta(minutes=5)), "Capped": True}
        first_start = None
        prior_start = None
        drift = 0
        capped_rows = []
        for index in range(72):
            clock = first + timedelta(minutes=5 * index)
            span = evaluate(look_expr, clock, checkpoint, params)
            begin = start_from_epoch(evaluate(epoch_expr, clock, checkpoint, params, lookback=span))
            if first_start is None:
                first_start = begin
            if prior_start is not None:
                if begin > prior_start:
                    failed.append(f"{path}: 72-run capped window moved forward at run {index + 1}")
                drift = int((first_start - begin).total_seconds() // 60)
            capture = clock
            stored_last = evaluate(last_expr, clock, checkpoint, params, capped=True,
                                   capture=capture, lookback=span)
            stored_cap = evaluate(capped_expr, clock, checkpoint, params, capped=True,
                                  capture=capture, lookback=span)
            capped_rows.append((clock, begin, stored_last, span))
            prior_start = begin
            checkpoint = {"LastRunUtc": iso(stored_last) if isinstance(stored_last, datetime) else stored_last,
                          "Capped": stored_cap}
        if drift > 72:
            failed.append(f"{path}: 72 capped runs drifted {drift} minutes (maximum 72)")
        if path.endswith("azuredeploy.json") and "Seperate-Repo/Playbooks" not in path:
            print(f"DRIFT 72 capped runs={drift}m first={capped_rows[0][1].isoformat()} last={capped_rows[-1][1].isoformat()}")

        # Fresh, blank legacy, 10080 initial window, midnight and next-day 09:00, and capped scan.
        for label, cp, first, initial in (
            ("missing", {}, datetime(2026, 12, 26, 23, 55), 10080),
            ("blank legacy", {"LastRunUtc": "", "Capped": "True"}, datetime(2026, 12, 26, 23, 55), 10080),
            ("missing Capped", {"LastRunUtc": iso(datetime(2026, 12, 27, 8, 55))}, datetime(2026, 12, 27, 9, 5), 600),
        ):
            got = evaluate(look_expr, first, cp, {**params, "InitialLookbackMinutes": initial})
            if not isinstance(got, int) or got < 1:
                failed.append(f"{path}: {label} checkpoint failed to produce a lookback")
            if label == "missing Capped" and got < 7200:
                failed.append(f"{path}: missing Capped did not permit the daily scan")
        # Previous capped runs bypass the seven-day clamp; ordinary and legacy rows do not.
        old = iso(datetime(2026, 12, 10, 0, 0))
        long_params = {**params, "InitialLookbackMinutes": 600}
        for value, expected_long in (("True", True), (True, True), ("False", False), (False, False), (None, False)):
            cp = {"LastRunUtc": old}
            if value is not None: cp["Capped"] = value
            long_span = evaluate(look_expr, datetime(2026, 12, 28, 12, 0), cp, long_params)
            if (long_span > 10080) != expected_long:
                failed.append(f"{path}: Capped={value!r} clamp behavior was {long_span}m")
        for op in ("not", "and", "or"):
            args = "'True'" if op == "not" else "'True', true"
            try:
                evaluate(f"@{op}({args})", datetime(2026, 12, 28, 12, 0), {}, params)
                failed.append(f"{path}: evaluator accepted a non-boolean {op} input")
            except TypeError:
                pass
        # Empty legacy LastRunUtc must choose the computed window start on a capped write.
        first = datetime(2026, 12, 26, 23, 55)
        blank = {"LastRunUtc": "", "Capped": "True"}
        span = evaluate(look_expr, first, blank, {**params, "InitialLookbackMinutes": 10080})
        blank_start = first - timedelta(minutes=span)
        blank_write = evaluate(last_expr, first, blank, {**params, "InitialLookbackMinutes": 10080},
                               capped=True, capture=first, lookback=span)
        if blank_write != iso(blank_start):
            failed.append(f"{path}: blank legacy LastRunUtc was not replaced by the window start")

        # A capped 10080-minute initial scan writes its window start, not an empty or run-start value.
        span = evaluate(look_expr, first, {}, {**params, "InitialLookbackMinutes": 10080})
        wanted = first - timedelta(minutes=span)
        got = evaluate(last_expr, first, {}, {**params, "InitialLookbackMinutes": 10080}, capped=True, capture=first, lookback=span)
        if got != iso(wanted): failed.append(f"{path}: first capped write did not persist its window start")
        next_day = datetime(2026, 12, 27, 9, 5)
        cp = {"LastRunUtc": got if isinstance(got, str) else iso(got), "Capped": True}
        span2 = evaluate(look_expr, next_day, cp, params)
        begin2 = start_from_epoch(evaluate(epoch_expr, next_day, cp, params, lookback=span2))
        if begin2 > wanted: failed.append(f"{path}: 10080 capped window moved forward at next-day 09:00")
        # A rescan itself capped must keep its computed 5-day start on the next attempt.
        scan_start = datetime(2026, 12, 28, 9, 20)
        prior = {"LastRunUtc": iso(datetime(2026, 12, 28, 8, 50)), "Capped": False}
        scan_span = evaluate(look_expr, scan_start, prior, params)
        scan_window = scan_start - timedelta(minutes=scan_span)
        saved = evaluate(last_expr, scan_start, prior, params, capped=True, capture=scan_start, lookback=scan_span)
        cp = {"LastRunUtc": saved if isinstance(saved, str) else iso(saved), "Capped": True}
        following = scan_start + timedelta(minutes=5)
        follow_span = evaluate(look_expr, following, cp, params)
        follow_window = start_from_epoch(evaluate(epoch_expr, following, cp, params, lookback=follow_span))
        if follow_window > scan_window: failed.append(f"{path}: capped daily scan window moved forward")
        if not isinstance(evaluate(capped_expr, scan_start, cp, params, capped=True, capture=scan_start, lookback=scan_span), bool):
            failed.append(f"{path}: Write_Checkpoint Capped expression returns text")
        # Exercise text, boolean, missing, and empty values with strict not/and/or semantics.
        for value in ("True", "False", True, False, None, ""):
            cp = {"LastRunUtc": iso(datetime(2026, 12, 28, 8, 50))}
            if value is not None: cp["Capped"] = value
            try:
                evaluate(look_expr, scan_start, cp, params)
            except Exception as exc:
                failed.append(f"{path}: Capped={value!r} raised {type(exc).__name__}: {exc}")

        if path.endswith("azuredeploy.json") and "Seperate-Repo/Playbooks" not in path:
            for row in rows:
                print(f"SIM {row[0]}Z capped={str(row[1]).lower()} window={row[2].isoformat()} LastRunUtc={row[3] if isinstance(row[3], str) else iso(row[3])} lookback={row[4]} CappedType={type(row[5]).__name__}")
    if failed:
        print("CHECKPOINT WINDOW FAILED")
        print("\n".join("  - " + item for item in failed))
        print(f"{len(failed)} failure(s)")
        return 1
    print(f"Checkpoint window: {len(FILES)} templates, strict types, daily scan, cap, and legacy checkpoints passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
