"""A copy of a Go file with a mark before each statement. The mark says that the line ran, also when the program ends right after it.
Line numbers stay as they are."""
import gomodel
from golook import below


def marked(path, source, name="proofAt"):
    """(text with marks, lines that have one). Raises ValueError when the file cannot be read."""
    u = gomodel.parse(path, source)
    if u.problems:
        raise ValueError(f"{path} cannot be read as a whole: {u.problems[0]}")
    at = {}
    for f in u.funcs:
        if f.node.k != "FuncDecl" or f.body is None or skipped(u, f):
            continue
        for b in below(f.body):
            if b.k == "Block":
                for s in b.body:
                    begin = getattr(s, "begin", None)
                    if begin is not None and s.k != "DeclS" or begin is not None and s.decls and s.decls[0].k == "Var":
                        at[begin] = s.line
    for d in u.vars:
        for v in d.values:
            for b in below(v):
                if b.k == "FuncLit":
                    for c in below(b.body):
                        if c.k == "Block":
                            at.update({s.begin: s.line for s in c.body if getattr(s, "begin", None) is not None and s.k != "DeclS"})
    out, last = [], 0
    for p in sorted(at):
        out += [source[last:p], f"{name}({at[p]}); "]
        last = p
    return "".join(out) + source[last:], sorted(set(at.values()))


def skipped(u, f):
    """Functions that must stay as they are: they run in places where nothing may be called."""
    return any(f.line - 6 <= n < f.line and c.startswith(("//go:nosplit", "//go:nowritebarrier", "//go:norace", "//go:systemstack")) for n, c in u.comments)


__all__ = ["marked"]
