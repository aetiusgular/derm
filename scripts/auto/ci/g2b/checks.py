#!/usr/bin/python3
"""The names of G2b stage 1's checks (B2), so that a check that did not run
fails the run (plan g2b_stage1_eval_plan.md 2.2, "How a missing check fails").

A check's id is the text of its "  pass: " line with each run value put out
(ports, chat ids, pids, times, the person's name). A second check of the same
text in one run is "<id> #2". A FAIL has no id: the id it should have given is
then missing, and the FAIL itself fails the run.

  checks.py names <log>
      the ids of a log's pass lines, one per line.
  checks.py required --old <name>=<log>... --exclude <file> --new <file>
      what g2b-mac.sh must run: every id the old scripts ran in this CI job,
      less the reviewed exclusion file, and every id of the reviewed
      g2b-new-checks. Prints "required <n>" and the ids. Exits 1, printing no
      list, when an old log has no end line "<name>: <n> passed, 0 failed" or
      its count is not its pass lines', when an excluded id was not run by an
      old script, when a new id was, and on an id written twice.
  checks.py compare <required> <ran> [--nf <file>]
      <ran> holds the texts of the checks that passed, one per line; <file>
      those that ended "NF with SIP on". Exits 0 only when the two sets are
      the same, each id once, and only NF_ID is in <file>. Prints each
      missing, extra and repeated id, then "checks: <n> of <m>".

Python's standard library alone; reads its files and writes nothing.
"""

import re
import sys

# The one check that may read a third state (plan 2.2, 2.4).
NF_ID = "M13 control: root's heap or vmmap, outside the profile, reads the live Claude Code (<readers>)"

RULES = [(re.compile(a), b) for a, b in (
    # "the runner's own folder" in CI's text and the Mac's derm-runner alike.
    (r"(?<![\w-])(?:derm-)?runner(?![\w-])", "<person>"),
    (r"/bridges/\d+", "/bridges/<uid>"),
    (r"derm-[0-9a-f]{12}(?:-[0-9a-f]{16})?(?![\w-])", "<chat>"),
    (r"/projects/(?!f{16})[0-9a-f]{16}(?![\w-])", "/projects/<project>"),
    (r"/agents/cic/", "/agents/cim15/"),
    (r"127\.0\.0\.1:\d+", "127.0.0.1:<port>"),
    (r"at port \d+", "at port <port>"),
    (r"pid \d+ at \d+ s \(\d+ \d+ ", "pid <pid> at <n> s (<uid> <uid> "),
    (r"CONNECT \d+ ms", "CONNECT <n> ms"),
    (r"ended in \d+ s \(root's watch; its own count \d+\)", "ended in <n> s (root's watch; its own count <n>)"),
    (r"refused fast \(\d+s\)", "refused fast (<n>s)"),
    (r"counter: \d+ TCP", "counter: <n> TCP"),
    (r"block rules \(\d+\)", "block rules (<n>)"),
    (r"\b(ours|other)=\d+", r"\1=<n>"),
    (r"one Swept line \(\{.*\}\)", "one Swept line (<json>)"),
    (r"does not sign in \(.*\)$", "does not sign in (<why>)"),
    (r"reads the live Claude Code \([a-z ]+\)", "reads the live Claude Code (<readers>)"),
    (r"or root's and empty \([^)]*\)", "or root's and empty (<stat>)"),
    (r"each of the \d+ requests", "each of the <n> requests"),
    (r"answer-\d+-\d+", "answer-<n>"),
    (r"hit-\d+-\d+", "hit-<n>"),
)]


class Bad(Exception):
    pass


def check_id(text):
    text = " ".join(text.split())
    for rule, put in RULES:
        text = rule.sub(put, text)
    return text


def ids_of(texts):
    out, seen = [], {}
    for t in texts:
        i = check_id(t)
        if not i:
            continue
        seen[i] = seen.get(i, 0) + 1
        out.append(i if seen[i] == 1 else "%s #%d" % (i, seen[i]))
    return out


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError as e:
        raise Bad("%s: %s" % (path, e.strerror))


def passes(lines):
    return [x[len("  pass: "):] for x in lines if x.startswith("  pass: ")]


def listed(path):
    """A reviewed file's ids: an empty line, "#" alone and a line that starts
    with "# " are comments."""
    ids = [x.rstrip() for x in read(path) if x.strip() and x.strip() != "#" and not x.startswith("# ")]
    twice = sorted({i for i in ids if ids.count(i) > 1})
    if twice:
        raise Bad("%s names twice: %s" % (path, "; ".join(twice)))
    if not ids:
        raise Bad("%s names no check" % path)
    return ids


def old_ids(name, path):
    lines = read(path)
    texts = passes(lines)
    ends = [x for x in lines if re.match(re.escape(name) + r": \d+ passed, \d+ failed$", x)]
    if ends != ["%s: %d passed, 0 failed" % (name, len(texts))] or not texts:
        raise Bad("%s: not one green end line of %s for its %d pass lines: %s" % (path, name, len(texts), ends or "none"))
    return ids_of(texts)


def required(old, exclude, new):
    ran = []
    for word in old:
        name, _, path = word.partition("=")
        ran += [i for i in old_ids(name, path) if i not in ran]
    if not ran:
        raise Bad("no old log was given")
    out, add = listed(exclude), listed(new)
    for what, ids in (("excluded, but no old script ran it", [i for i in out if i not in ran]),
                      ("called new, but an old script ran it", [i for i in add if i in ran])):
        if ids:
            raise Bad("%s:\n  %s" % (what, "\n  ".join(ids)))
    gone = set(out)
    return [i for i in ran if i not in gone] + add


def read_required(path):
    lines = read(path)
    m = re.match(r"required (\d+)$", lines[0]) if lines else None
    ids = lines[1:]
    if not m or int(m.group(1)) != len(ids) or not ids or len(set(ids)) != len(ids) or not all(ids):
        raise Bad("%s is not a list of required checks with its count" % path)
    return ids


def compare(want, ran, nf):
    """The lines to print, and whether the run had exactly the wanted checks."""
    got, third = ids_of(ran), ids_of(nf)
    said = ["not allowed to read NF: %s" % i for i in third if i != NF_ID]
    said += ["both passed and NF: %s" % i for i in third if i in got]
    got += third
    have = set(got)
    said += ["missing: %s" % i for i in want if i not in have]
    said += ["not in the list: %s" % i for i in got if i not in set(want)]
    said += ["repeated: %s" % i for i in sorted({i for i in got if got.count(i) > 1})]
    good = not said and len(got) == len(want)
    return said + ["checks: %d of %d%s" % (len(have & set(want)), len(want), ", 1 of them NF with SIP on" if third else "")], good


def main(argv):
    try:
        if argv[:1] == ["names"] and len(argv) == 2:
            print("\n".join(ids_of(passes(read(argv[1])))))
            return 0
        if argv[:1] == ["required"]:
            at, words = None, {"--old": [], "--exclude": [], "--new": []}
            for a in argv[1:]:
                if a in words:
                    at = a
                elif at:
                    words[at].append(a)
                else:
                    raise Bad("unknown word %s" % a)
            if len(words["--exclude"]) != 1 or len(words["--new"]) != 1:
                raise Bad("one --exclude and one --new")
            ids = required(words["--old"], words["--exclude"][0], words["--new"][0])
            print("\n".join(["required %d" % len(ids)] + ids))
            return 0
        if argv[:1] == ["compare"] and (len(argv) == 3 or (len(argv) == 5 and argv[3] == "--nf")):
            said, good = compare(read_required(argv[1]), read(argv[2]), read(argv[4]) if len(argv) == 5 else [])
            print("\n".join(said))
            return 0 if good else 1
    except Bad as e:
        print("checks.py: %s" % e, file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
