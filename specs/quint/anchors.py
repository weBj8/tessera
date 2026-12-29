#!/usr/bin/env python3
"""Ties the models to the code they describe (docs/development.md, "Protocol
models").

The replays run the decisions of tess-core as they are. What they cannot run
are the steps the kernel C takes around them, which the models and the replay
drivers write down by hand. anchors.txt names those functions for each model,
with a hash of their code (comments and spacing left out). If one changes, the
model has to be compared with it again.

    anchors.py check            fails and names what changed
    anchors.py update MODEL...  records the code as it is, after that comparison
"""
import hashlib
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FILE = HERE / "anchors.txt"


def bare(text):
    """Code without comments and spacing; strings stay as they are."""
    token = re.compile(
        r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|\s+', re.S)
    return token.sub(
        lambda m: m.group(0) if m.group(0)[0] == '"' else " ", text)


def body(path, name):
    """The definition of function `name` in a C or Rust file."""
    text = bare((ROOT / path).read_text())
    if path.endswith(".rs"):
        starts = re.finditer(r"\bfn %s\s*[(<]" % re.escape(name), text)
    else:
        starts = re.finditer(r"[\w*] ?\*?\b%s ?\(" % re.escape(name), text)
    found = []
    for m in starts:
        # Its parameters, then `{`; a declaration or a call has something else.
        i = text.index("(", m.start())
        depth = 0
        while True:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
            if depth == 0:
                break
        opens = re.match(r"[^;{}]*\{" if path.endswith(".rs") else r" *\{", text[i:])
        if not opens:
            continue
        j = i + opens.end()
        depth = 1
        while depth:
            c = text[j]
            if c == '"':
                j = re.compile(r'"(?:\\.|[^"\\])*"', re.S).match(text, j).end()
                continue
            if c == "'" and (q := re.compile(r"'(?:\\.|[^'\\])'").match(text, j)):
                j = q.end()
                continue
            depth += {"{": 1, "}": -1}.get(c, 0)
            j += 1
        found.append(text[m.start():j])
    if len(found) != 1:
        raise SystemExit(f"{path}: {len(found)} definitions of {name}, one expected")
    return found[0]


def digest(path, name):
    code = re.sub(r"\s+", "", body(path, name))
    return hashlib.sha256(code.encode()).hexdigest()[:16]


def by_hand():
    """Works queued without tess_queue(), which asks tess_core::queues."""
    ruled = re.compile(
        r"(?:queue(?:_delayed)?_work(?:_on)?|mod_delayed_work)\( ?(?:[^,]+, ?)?"
        r"tm\.(wb|io|dir|reap|range|flush|svc|recover|nsd_\w+|maint|settle|job|copy)_wq, ?&([\w.>\]\[-]+)")
    # Explicit per-queue allowlist for non-blocking or one-per-mount/internal
    # works outside tess_core::queues:
    # - svc:    heartbeat increment (waits for nothing).
    # - io:     periodic sync, alloc report, plock settle (each one per mount).
    # - maint:  bounded reclaim-path mount maintenance (reap, shed, token
    #           shrinker, orphan scan, mount prepare).
    # - settle: unbounded unsettled NSD write settle retries.
    # - copy:   per-disk flush and secondary replica copy writes.
    own = {
        ("svc", "tm.svc_hb_work"),
        ("io", "s->sync_work"),
        ("io", "s->alloc_work"),
        ("io", "s->plock_work"),
        ("maint", "s->reap_work"),
        ("maint", "s->shed_work"),
        ("maint", "s->reclaim_work"),
        ("maint", "s->orphan_work"),
        ("maint", "pw->work"),
        ("settle", "u->work"),
        ("copy", "d->flush_work"),
        ("copy", "w[i].work"),
    }
    return [f"  {p.relative_to(ROOT)}: {m.group(0)}: not queued by tess_queue()"
            for p in sorted((ROOT / "kernel").rglob("*.c"))
            for m in ruled.finditer(bare(p.read_text()))
            if (m.group(1), m.group(2)) not in own]


def main(args):
    lines = FILE.read_text().splitlines()
    models = {p.stem for p in HERE.glob("*.qnt")}
    update = set(args[1:]) if args[:1] == ["update"] else set()
    if args[:1] not in (["check"], ["update"]) or not update <= models:
        raise SystemExit(__doc__)
    out, bad, seen = [], [], set()
    for line in lines:
        if not line or line.startswith("#"):
            out.append(line)
            continue
        model, where, *old = line.split()
        if model not in models:
            raise SystemExit(f"anchors.txt: no model {model}")
        seen.add(model)
        path, name = where.split(":")
        now = digest(path, name)
        if model in update:
            old = [now]
        elif old != [now]:
            bad.append(f"  {model}.qnt: {where}")
        out.append(" ".join([model, where, *old]))
    for m in sorted(models - seen):
        bad.append(f"  {m}.qnt: names no code")
    if update:
        FILE.write_text("\n".join(out) + "\n")
    if hand := by_hand():
        print("\n".join(hand))
        return 1
    if bad:
        print("Compare these models with the code, then `anchors.py update MODEL`:")
        print("\n".join(bad))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
