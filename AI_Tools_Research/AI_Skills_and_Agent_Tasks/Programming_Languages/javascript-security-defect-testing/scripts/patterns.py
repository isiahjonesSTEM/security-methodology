#!/usr/bin/env python3
"""Tell whether a JavaScript pattern can take extremely long on some text, by reading its structure.

  python3 patterns.py 'PATTERN'
"""
import re
import sys
import warnings

try:
    from re import _parser as sre
    from re import _constants as C
except ImportError:                                          # before Python 3.11
    import sre_constants as C
    import sre_parse as sre

ALL = frozenset(range(0, 256)) | {300}                       # 300 stands for every character above
WORD = frozenset(ord(c) for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
DIGIT = frozenset(ord(c) for c in "0123456789")
SPACE = frozenset(ord(c) for c in " \t\n\r\f\v") | {0xA0}
BIG = 25                                                     # a repeat above this counts as without an end


def to_python(src):
    """The same pattern in the words of Python; what does not exist there is replaced by something as wide."""
    s = re.sub(r"\(\?<([A-Za-z_$][\w$]*)>", "(", src)
    s = re.sub(r"\\k<[^>]*>", "", s)
    s = re.sub(r"\\p\{[^}]*\}", r"\\w", s)
    s = re.sub(r"\\P\{[^}]*\}", r"\\W", s)
    s = re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: "\\u0100", s)
    s = re.sub(r"\(\?<([=!])", r"(?\1", s)
    s = s.replace("[^]", r"[\s\S]").replace("[]", "(?!)")
    s = re.sub(r"\\c[A-Za-z]", " ", s)
    s = re.sub(r"\\([/\-_'\"`@#%&,:;<>=~! eghiyzCEFGHIJKLMNOPQRTUVXYZ])", lambda m: re.escape(m[1]) if not m[1].isalpha() else m[1], s)
    s = re.sub(r"(?<!\\)\{(?!\d)", r"\\{", s)
    s = re.sub(r"\(\?[ims-]+:", "(?:", s)
    return s


def chars(op, av):
    """Characters one step of the pattern takes, or None when it is not a single step."""
    if op is C.LITERAL:
        return frozenset({av if av < 256 else 300})
    if op is C.NOT_LITERAL:
        return ALL - {av}
    if op is C.ANY:
        return ALL - {10}
    if op is C.IN:
        out, neg = set(), False
        for o, v in av:
            if o is C.NEGATE:
                neg = True
            elif o is C.LITERAL:
                out.add(v if v < 256 else 300)
            elif o is C.RANGE:
                out.update(range(v[0], min(v[1], 255) + 1))
                if v[1] > 255:
                    out.add(300)
            elif o is C.CATEGORY:
                out |= {C.CATEGORY_DIGIT: DIGIT, C.CATEGORY_NOT_DIGIT: ALL - DIGIT, C.CATEGORY_SPACE: SPACE, C.CATEGORY_NOT_SPACE: ALL - SPACE, C.CATEGORY_WORD: WORD, C.CATEGORY_NOT_WORD: ALL - WORD}.get(v, ALL)
        return ALL - out if neg else frozenset(out)
    return None


def first(seq, i=0):
    """(characters that can come first from place i on, whether nothing at all can be enough)."""
    out = set()
    for op, av in list(seq)[i:]:
        c = chars(op, av)
        if c is not None:
            return out | c, False
        if op in (C.MAX_REPEAT, C.MIN_REPEAT) or getattr(C, "POSSESSIVE_REPEAT", None) is op:
            f, e = first(av[2])
            out |= f
            if av[0] > 0 and not e:
                return out, False
        elif op is C.SUBPATTERN:
            f, e = first(av[-1])
            out |= f
            if not e:
                return out, False
        elif op is C.BRANCH:
            empty = False
            for b in av[1]:
                f, e = first(b)
                out |= f
                empty = empty or e
            if not empty:
                return out, False
        elif op is C.AT:
            continue
        elif op is C.GROUPREF:
            return out | ALL, True
    return out, True


def letters(seq):
    """Every character the sequence can take anywhere."""
    out = set()
    for op, av in seq:
        c = chars(op, av)
        if c is not None:
            out |= c
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            out |= letters(av[2])
        elif op is C.SUBPATTERN:
            out |= letters(av[-1])
        elif op is C.BRANCH:
            for b in av[1]:
                out |= letters(b)
    return out


def flat(seq):
    """Groups that are there once are opened up."""
    out = []
    for op, av in seq:
        if op is C.SUBPATTERN:
            out += flat(av[-1])
        else:
            out.append((op, av))
    return out


def endless(op, av):
    return op in (C.MAX_REPEAT, C.MIN_REPEAT) and (av[1] is C.MAXREPEAT or av[1] >= BIG)


def ambiguous(seq):
    """True when one text can be split into rounds of this repeat in more than one way."""
    seq = flat(seq)
    for i, (op, av) in enumerate(seq):
        if op is C.BRANCH:
            alts = [flat(b) for b in av[1]]
            rest, _ = first(seq, i + 1)
            for a in range(len(alts)):
                if ambiguous(alts[a]) and len(seq) == 1:
                    return True
                for b in range(a + 1, len(alts)):
                    fa, fb = first(alts[a])[0], first(alts[b])[0]
                    if (fa & fb or not alts[a] and not alts[b]) and (same_text(alts[a], alts[b])):
                        return True
        if endless(op, av):
            common = letters(av[2])                            # (a+)+, (\w+\s?)+, ([a-z]+.)+: one character that fits every part
            for j, x in enumerate(seq):
                if j != i and not optional(x):
                    common = common & letters([x])
            if common:
                return True
        if op in (C.MAX_REPEAT, C.MIN_REPEAT) and ambiguous(av[2]) and endless(op, av):
            return True
    return False


def optional(x):
    op, av = x
    return op is C.AT or op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] == 0 or op is C.BRANCH and any(first(b)[1] for b in av[1])


def same_text(a, b):
    """Two ways of an alternative that can take the same text."""
    if not a or not b:
        return not a and not b
    ca = [chars(*x) for x in a]
    cb = [chars(*x) for x in b]
    if None not in ca and None not in cb:
        if len(ca) != len(cb):
            short, long_ = (ca, cb) if len(ca) < len(cb) else (cb, ca)
            return len(short) == 1 and all(short[0] & x for x in long_)
        return all(x & y for x, y in zip(ca, cb))
    if len(a) == 1 and len(b) == 1:
        return bool(letters(a) & letters(b))
    one, many = (a, b) if None not in ca else (b, a)
    if len(many) == 1 and endless(*many[0]):
        return all((chars(*x) or set()) & letters(many) for x in one)
    return False


def collide(mine, behind, seen=0):
    """A second open repeat follows that takes the same characters, and something after it can fail."""
    for i, x in enumerate(behind):
        rest = behind[i + 1:]
        c = chars(*x)
        if c is not None:
            if not c & mine or seen > 2:
                return False
            seen += 1
            continue
        if x[0] is C.BRANCH:
            return any(collide(mine, flat(b) + rest, seen) for b in x[1][1])
        if endless(*x):
            both = letters(x[1][2]) & mine
            if both and len(flat(x[1][2])) == 1:
                return any(not optional(y) or y[0] is C.AT and y[1] is C.AT_END for y in rest)
            if x[1][0] == 0:
                continue
            return False
        if x[0] in (C.MAX_REPEAT, C.MIN_REPEAT):
            if collide(mine, flat(x[1][2]) + rest, seen):
                return True
            if x[1][0] == 0:
                continue
            return False
        if x[0] in (C.AT, C.ASSERT, C.ASSERT_NOT):
            continue
        return False
    return False


def again(items):
    """An open repeat near the beginning, and no fixed beginning: every character is a new start."""
    seen = set()
    for i, x in enumerate(items[:4]):
        if endless(*x) and len(flat(x[1][2])) == 1:
            c = letters(x[1][2])
            rest = items[i + 1:]
            must = [y for y in rest if not optional(y) or y == (C.AT, C.AT_END)]
            if must == [(C.AT, C.AT_END)] and len(c) > 200:       # .*$ cannot fail
                return False
            return bool(must) and (not seen or seen <= c) and not first(rest)[0] >= c and bool(c)
        if endless(*x) and i == 0 and x[1][0] > 0 and len(items) > 1:      # (?:\r\n|\n)+$
            return items[1] == (C.AT, C.AT_END)
        c = chars(*x)
        if c is None or len(c) > 60:
            return False
        seen |= c
    return False


def walk(seq, after, out, deep=0):
    """Collect what is slow. after = what must still come behind this part."""
    items = flat(seq)
    for i, (op, av) in enumerate(items):
        if op is C.BRANCH:
            for b in av[1]:
                walk(b, items[i + 1:] + after, out, deep + 1)
        elif op in (C.ASSERT, C.ASSERT_NOT):
            walk(av[1], [(C.LITERAL, 1)], out, deep + 1)
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            behind = items[i + 1:] + after
            must = any(not optional(x) or x[0] is C.AT and x[1] is C.AT_END for x in behind)
            if endless(op, av):
                if ambiguous(av[2]) and must:
                    out.append("grows with every character more: twice the work, and twice again")
                mine = letters(av[2])
                if len(flat(av[2])) == 1 and chars(*flat(av[2])[0]) is not None and collide(mine, behind):
                    out.append("grows with the square of the length or more")
            walk(av[2], [(C.LITERAL, 1)] if endless(op, av) and must else behind, out, deep + 1)


def slow(src, flags=""):
    """What makes this pattern slow, or None."""
    if not re.search(r"[*+]|\{\d+,\d*\}", src) or len(src) > 3000:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = sre.parse(to_python(src))
    except Exception:                                        # not readable with the words of Python: say nothing
        return None
    out = []
    try:
        walk(list(tree), [], out)
        if not out:
            items = flat(list(tree))
            ways = [flat(b) for b in items[0][1][1]] if len(items) == 1 and items[0][0] is C.BRANCH else [items]
            if "y" not in flags and any(again(w) for w in ways):
                out.append("starts again at every character, so it grows with the square of the length")
    except RecursionError:
        return None
    return out[0] if out else None


if __name__ == "__main__":
    print(slow(sys.argv[1]) or "nothing slow found")
