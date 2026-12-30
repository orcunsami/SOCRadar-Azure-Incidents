"""Evaluate the subset of the Logic Apps expression language the import workflow uses.

Lets the tests run the template's own expressions on synthetic alarms instead of a Python
copy of them. if() is lazy, as in the service. An unknown function raises.
"""
import base64
import datetime
import functools
import json
import re

TOKEN = re.compile(r"\s*(?:('(?:[^']|'')*')|(-?\d+)|([A-Za-z_]\w*)|(\?\[|\[|\]|\(|\)|,))")


def text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def ticks(stamp):
    """.NET ticks: 100 ns units since 0001-01-01."""
    moment = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")).replace(tzinfo=None)
    return (moment - datetime.datetime(1, 1, 1)) // datetime.timedelta(microseconds=1) * 10


@functools.lru_cache(maxsize=None)
def parse(source):
    tokens, position = [], 0
    while position < len(source):
        match = TOKEN.match(source, position)
        if not match:
            raise ValueError("cannot read expression at: " + source[position:position + 40])
        tokens.append(match.groups())
        position = match.end()
    index = [0]

    def punct():
        return tokens[index[0]][3] if index[0] < len(tokens) else None

    def take_one():
        index[0] += 1
        return tokens[index[0] - 1]

    def node():
        literal, number, name, _ = take_one()
        if literal is not None:
            result = ("lit", literal[1:-1].replace("''", "'"))
        elif number is not None:
            result = ("lit", int(number))
        elif name in ("true", "false", "null"):
            result = ("lit", {"true": True, "false": False, "null": None}[name])
        else:
            take_one()
            args = []
            while punct() != ")":
                args.append(node())
                if punct() == ",":
                    take_one()
            take_one()
            result = ("call", name, args)
        while punct() in ("?[", "["):
            take_one()
            key = node()
            take_one()
            result = ("get", result, key)
        return result

    tree = node()
    if index[0] != len(tokens):
        raise ValueError("trailing text in expression: " + source)
    return tree


def run(tree, context):
    if tree[0] == "lit":
        return tree[1]
    if tree[0] == "get":
        holder, key = run(tree[1], context), run(tree[2], context)
        if holder is None:
            return None
        if isinstance(holder, dict):
            return holder.get(key)
        if isinstance(holder, list):
            return holder[key] if key < len(holder) else None
        raise TypeError("property %r read on a %s" % (key, type(holder).__name__))
    name, args = tree[1], tree[2]
    if name == "if":
        return run(args[1] if run(args[0], context) else args[2], context)
    values = [run(a, context) for a in args]
    if name in ("outputs", "items", "variables", "parameters", "body", "actions"):
        return context[name][values[0]]
    if name == "coalesce":
        return next((v for v in values if v is not None), None)
    functions = {
        "createArray": lambda *a: list(a),
        "greater": lambda a, b: a > b,
        "greaterOrEquals": lambda a, b: a >= b,
        "less": lambda a, b: a < b,
        "equals": lambda a, b: a == b,
        "and": lambda *a: all(a),
        "or": lambda *a: any(a),
        "not": lambda a: not a,
        "add": lambda a, b: a + b,
        "sub": lambda a, b: a - b,
        "mul": lambda a, b: a * b,
        "div": lambda a, b: a // b,
        "length": len,
        "empty": lambda a: a in (None, "", [], {}),
        "base64": lambda a: base64.b64encode(a.encode("utf-8")).decode("ascii"),
        "string": text,
        "json": json.loads,
        "concat": lambda *a: "".join(text(v) for v in a),
        "take": lambda a, n: a[:n],
        "lessOrEquals": lambda a, b: a <= b,
        "substring": lambda a, start, size: a[start:start + size],
        "skip": lambda a, n: a[n:],
        "union": lambda a, b: {**a, **b} if isinstance(a, dict) else a + [v for v in b if v not in a],
        "addMinutes": lambda stamp, n, _format: (datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                                                 + datetime.timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mod": lambda a, b: a % b,
        "ticks": ticks,
        "startsWith": lambda a, b: a.startswith(b),
        "endsWith": lambda a, b: a.endswith(b),
        "setProperty": lambda o, k, v: {**o, k: v},
        "removeProperty": lambda o, k: {x: y for x, y in o.items() if x != k},
        "contains": lambda a, b: b in a,
        "replace": lambda a, old, new: a.replace(old, new),
        "first": lambda a: a[0] if a else None,
        "triggerBody": lambda: context["triggerBody"],
        "utcNow": lambda *_: context.get("now", "2026-01-01T00:00:00Z"),
    }
    return functions[name](*values)


def evaluate(value, context):
    """A template value as the service would see it: '@expr', 'a @{expr} b', or plain data."""
    if isinstance(value, dict):
        return {k: evaluate(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [evaluate(v, context) for v in value]
    if not isinstance(value, str):
        return value
    if value.startswith("@") and not value.startswith("@{"):
        return run(parse(value[1:]), context)
    out, position = [], 0
    while True:
        start = value.find("@{", position)
        if start < 0:
            return "".join(out) + value[position:]
        depth, end, quoted = 1, start + 2, False
        while depth:
            character = value[end]
            if character == "'":
                quoted = not quoted
            elif not quoted and character == "{":
                depth += 1
            elif not quoted and character == "}":
                depth -= 1
            end += 1
        out.append(value[position:start] + text(run(parse(value[start + 2:end - 1]), context)))
        position = end


def condition(expression, context):
    """The {"and": [...]} form an If action uses."""
    (name, args), = expression.items()
    if name in ("and", "or"):
        return (all if name == "and" else any)(condition(a, context) for a in args)
    if name == "not":
        return not condition(args, context)
    values = [evaluate(a, context) for a in args]
    return run(("call", name, [("lit", v) for v in values]), context)
