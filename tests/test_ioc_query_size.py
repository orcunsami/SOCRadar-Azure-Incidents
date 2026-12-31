#!/usr/bin/env python3
"""The query that extracts indicators carries the alarm in its own text, so its size must be bounded.

Azure accepted 750,000 bytes and answered 400 "Request entity too large" for 800,000 (measured). The template's own
expression runs here; the queries' own patterns run on the text that Kusto would decode.
"""
import base64
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logicapp_eval  # noqa: E402

REPO = Path(os.environ.get("IOC_QUERY_REPO", Path(__file__).resolve().parents[1]))
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
QUERIES = {
    "Run_IoC_Regex_Query": "Compose_IoC_Source",
    "Run_AlertBacked_IoC_Regex_Query": "Compose_AlertBacked_IoC_Source",
    "BF_Run_IoC_Regex_Query": "BF_Compose_IoC_Source",
}
# 700,000 bytes in base64, plus the marker. The rest of the query needs about 3,000 more.
LIMIT = 933_336 + 16
failures = []
checks = 0


def check(ok, message):
    global checks
    checks += 1
    if not ok:
        failures.append(message)


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def cut_word(pattern, raw):
    """replace_regex(raw, pattern, '') for a pattern that is one class, repeated, before the marker at the end."""
    kind, count = re.fullmatch(r"(\[\^.*\])(\*|\{0,\d+\})#cut#\$", pattern).groups()
    if not raw.endswith("#cut#"):
        return raw
    end = len(raw) - len("#cut#")
    start = end
    limit = end if count == "*" else int(count[3:-1])
    while start and end - start < limit and re.match(kind, raw[start - 1]):
        start -= 1
    return raw[:start]


def searched(query, source_name, source):
    """(base64 characters in the query, text the patterns run on)"""
    sent = logicapp_eval.evaluate(query, {"outputs": {source_name: source}})
    encoded = re.match(r"print raw = base64_decode_tostring\('([^']*)'\)", sent).group(1)
    raw = base64.b64decode(encoded).decode("utf-8")
    strip = re.search(r"extend raw = replace_regex\(raw, @'(.*?)', ''\)", sent)
    return len(encoded), cut_word(strip.group(1), raw) if strip else raw


def domains(query, raw):
    pattern = re.search(r"extend Doms0 = extract_all\(@'(.*?)', tolower\(nourl\)\)", query).group(1)
    return set(re.findall(pattern, re.sub(r"https?://\S+", " ", raw).lower()))


def urls(query, raw):
    return set(re.findall(re.search(r"extend Urls0 = extract_all\(@'(.*?)', raw\)", query).group(1), raw))


FIRST = "first-domain.com 192.0.2.7 https://first.example.com/a "
SMALL = {
    "short": FIRST + "text",
    "unicode": FIRST + "\u6f22\u5b57 \u00fc" * 100,
    "just under": FIRST + "x " * ((700_000 - len(FIRST)) // 2),
}
LARGE = {
    "ascii 950k": FIRST + '{"user":"u1","v":"abc"},' * 40_000,
    "ascii just over": FIRST + "x " * 350_000,
    "some accents": FIRST + "abcdefgh \u00fc" * 90_000,
    "cjk": FIRST + "\u6f22\u5b57 " * 300_000,
    "cjk without spaces": FIRST + "\u6f22" * 900_000,
    "start just over": FIRST + "\u00fc" * 150_000 + "x" * 600_000,
}

for path in TEMPLATES:
    doc = json.loads((REPO / path).read_text(encoding="ascii"))
    for action, source_name in QUERIES.items():
        found = [n[action] for n in walk(doc) if isinstance(n.get(action), dict) and "inputs" in n[action]]
        check(len(found) == 1, "%s: expected one %s" % (path, action))
        if len(found) != 1:
            continue
        query = found[0]["inputs"]["body"]["query"]
        label = "%s %s " % (path, action)
        for name, source in SMALL.items():
            check(searched(query, source_name, source)[1] == source, label + name + ": must be searched whole")
        for name, source in LARGE.items():
            size, raw = searched(query, source_name, source)
            check(size <= LIMIT, "%s%s: %d base64 characters in the query" % (label, name, size))
            check("first-domain.com" in domains(query, raw) and "https://first.example.com/a" in urls(query, raw),
                  label + name + ": an indicator at the start is lost")
            solid = name in ("cjk without spaces", "start just over")  # one endless word: only what is before it stays
            check(source.startswith(raw) and (len(raw) > 229_000 or solid), label + name + ": searched text is not the start of the alarm")
        # JSON text with commas but no spaces keeps everything before the cut.
        for sep in ("\\", ",", ";", "<", "|"):
            packed = "".join("site%d.example.com:user%d%s" % (n, n, sep) for n in range(40_000))
            kept = domains(query, searched(query, source_name, packed)[1])
            check(len(kept) > 15_000, "%s%r: only %d domains kept in text without spaces" % (label, sep, len(kept)))
            check(kept <= {"site%d.example.com" % n for n in range(40_000)}, "%s%r: a cut domain was reported" % (label, sep))
        # In JSON text a line break is backslash + n: "\nevil.com" must not become "nevil.com".
        content = {"a": "one\nevil.com\r\ntwo.net\tbad.org", "b": "C:\\new.com \\\\readme.net"}
        item = {"alarm_text": "x", "content": content}
        compose = next(n[source_name] for n in walk(doc) if isinstance(n.get(source_name), dict))["inputs"]
        source = logicapp_eval.evaluate(compose, {"items": {"For_Each_Alarm": item, "For_Each_Alarm_AlertBacked": item},
                                                  "body": {"Fetch_Backfill_Alarm": {"data": [item]}}})
        check(domains(query, source) == {"evil.com", "two.net", "bad.org", "new.com", "readme.net"},
              label + "line breaks in the content: %s" % sorted(domains(query, source)))
        plain = {"alarm_text": "x", "content": "C:\\new.com CORP\\root.example.com\nline.org"}
        source = logicapp_eval.evaluate(compose, {"items": {"For_Each_Alarm": plain, "For_Each_Alarm_AlertBacked": plain},
                                                  "body": {"Fetch_Backfill_Alarm": {"data": [plain]}}})
        check(domains(query, source) == {"new.com", "root.example.com", "line.org"},
              label + "content that is plain text: %s" % sorted(domains(query, source)))
        # A URL of any length that reaches the cut is left out, never reported half.
        source = FIRST + "x " * 299_000 + "https://long.example.com/" + "p" * 400_000
        check(urls(query, searched(query, source_name, source)[1]) == {"https://first.example.com/a"},
              label + "half of a long URL was reported")
        # The cut lands inside each of these: "evil-domain.com" must not become "evil-domain.co".
        for tail in ("evil-domain.com.example.net", "https://evil.example.com/path/to/page"):
            for offset in range(1, len(tail)):
                source = (FIRST + "x " * 310_000)[:600_000 - offset - 1] + " " + tail + " y" * 60_000
                raw = searched(query, source_name, source)[1]
                check(domains(query, raw) <= {"first-domain.com"} and urls(query, raw) == {"https://first.example.com/a"},
                      "%scut at %d of %s left a wrong indicator" % (label, offset, tail))

if failures:
    print("IOC QUERY SIZE CHECK FAILED (%d of %d)" % (len(failures), checks))
    print(*failures[:20], sep="\n")
    sys.exit(1)
print("IoC query size: %d checks passed." % checks)
