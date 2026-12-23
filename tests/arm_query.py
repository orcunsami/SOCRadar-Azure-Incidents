"""Render a rule query whose status line is selected by an ARM if expression."""


def split_args(body):
    parts, depth, cur, quote, i = [], 0, "", False, 0
    while i < len(body):
        ch = body[i]
        if quote:
            cur += ch
            if ch == "'":
                if body[i + 1:i + 2] == "'":
                    cur += "'"
                    i += 1
                else:
                    quote = False
        elif ch == "'":
            quote = True
            cur += ch
        elif ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur.strip())
    return parts


def lit(s):
    assert s[0] == s[-1] == "'", s[:40]
    return s[1:-1].replace("''", "'")


def render(expr, on_hold, all_statuses=False):
    """Evaluate the current or historical rule query, or return a plain query."""
    if not expr.startswith("[concat("):
        return expr
    pieces = split_args(expr[len("[concat("):-2])
    out = ""
    conditions = {
        "parameters('ImportOnHold')": on_hold,
        "or(parameters('ImportOnHold'), parameters('ImportAllStatuses'))": on_hold or all_statuses,
    }
    for p in pieces:
        if p.startswith("if("):
            condition, selected, default = split_args(p[len("if("):-1])
            out += lit(selected if conditions[condition] else default)
        else:
            out += lit(p)
    return out
