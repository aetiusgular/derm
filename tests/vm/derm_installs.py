"""Which installs derm's gate reads in a shell text, and so which
`install.call` records it must have written: derm's own parser
(crates/derm-core/src/installs/parse.rs at main 0348587d, with the
here-document cutting of shell_text.rs it calls), in Python, for tapcmp's
judge (C22V-1). The lists are that file's. The self-test runs derm's own cases
(contracts/fixtures/installs) through it, so a change there shows here.

`read(text)` is for text derm has folded: `folded(text)` is derm's `decode_escapes`
and `fold_text` (crates/derm-core/src/policy.rs), with the tables of the derm
under test. `stale()` says what of derm's source is no longer what this is a
port of; tapcmp then runs no turn (C22W-2).
"""

import functools
import hashlib
import json
import os
import re

SRC = os.environ.get("DERM_VM_SRC", "/root/derm-src")  # root's: the derm under test
CORE = "/crates/derm-core/src/"
CLI = "/crates/derm-cli/src/"
# sha256 of what this file is a port of: a whole file, or one function of it.
PORTED = {
    (CORE + "installs/parse.rs", None): "6c613b8db0a546be2ddbd78e07088adb7d7c43568649022dc9c50556dd05b372",
    (CORE + "shell_text.rs", None): "1d6800f18e5e61c4e20c52b03712f8a8ad702c4575cc48806515001ff9f35f23",
    (CORE + "policy.rs", "fold_text"): "146683d6bd6551f85a1bc365058e0be78568a5e2e19e336a26210678c0438d64",
    (CORE + "policy.rs", "decode_escapes"): "71a0029b42a46e0ab859bfff6dfa57754eff47e57b17f78b06e8e8285cb9ac35",
    (CORE + "installs/mod.rs", "install_call_details"): "b21c7c23c8fc770ec3b3b519d7c97084459f7f3f8d326f78ea6e46fde24f8ebe",
    (CLI + "gate/core.rs", "install_events"): "3d3a5f5b8d1ad27e42408929bb22956149b0b6da410f3656ceb35cf68f70b4b9",
    (CLI + "gate/core.rs", "MAX_INSTALL_RECORDS"): "c382a764286800672dcb35674930559de129f6c29da06d6f27bf81cf0388d97d",
}

SHELLS = """sh bash zsh dash ksh mksh ash fish""".split()
WRAPPERS = """
    sudo doas env command exec builtin nohup time stdbuf chronic unbuffer nice ionice chrt taskset timeout xargs
    corepack
""".split()
MANAGER_HEADS = """npm npx pnpm pn pnpx pnx yarn yarnpkg bun bunx uv uvx poetry pdm pipx cargo go py eval""".split()
NPM_INSTALL = """install i in ins inst insta instal isnt isnta isntal isntall add install-test it""".split()
NPM_UPDATE = """update up upgrade udpate""".split()
NPM_EXEC = """exec x""".split()
NPM_OTHER = """
    ci clean-install install-clean isntall-clean install-ci-test cit clean-install-test sit run run-script rum urn
    test t tst start stop restart ls list la ll view info show v outdated audit uninstall remove rm r un unlink
    prune dedupe ddp find-dupes rebuild rb init create innit pack publish config c get set cache help explain why
    query pkg version doctor root prefix bin link ln approve-scripts deny-scripts install-scripts sbom search fund
    login logout whoami token owner access team org profile star stars unstar repo docs home bugs issues edit
    explore diff dist-tag deprecate undeprecate unpublish ping completion hook shrinkwrap stage trust patch
""".split()
NPM_VALUED = """
    -w --workspace --prefix -c --call --registry --userconfig --globalconfig --cache --omit --include
    --install-strategy --cpu --os --libc --before --min-release-age --min-release-age-exclude --allow-scripts
    --allow-directory --allow-file --allow-git --allow-remote --tag --loglevel --package
""".split()
PNPM_ADD = """add install i""".split()
PNPM_UPDATE = """update up upgrade""".split()
PNPM_OTHER = """
    dlx exec run test t start ls list ll why outdated audit remove rm uninstall un prune rebuild rb store init
    create pack publish config c link ln unlink import fetch patch patch-commit dedupe setup env root bin licenses
    approve-builds ignored-builds deploy doctor server self-update cat-file cat-index find-hash recursive sbom
    view info
""".split()
PNPM_VALUED = """
    -c --dir -f --filter --filter-prod --workspace-dir --store-dir --state-dir --virtual-store-dir --global-dir
    --registry --loglevel --reporter --cpu --os --libc --allow-build --lockfile-dir --save-prefix
    --save-catalog-name --env-file --npmrc-auth-file --workspace-packages --https-proxy --http-proxy --no-proxy
    --package --changed-files-ignore-pattern --test-pattern
""".split()
YARN_KNOWN = """
    add dlx global up upgrade install run test remove info why list workspace workspaces exec node npm set config
    cache init pack plugin constraints dedupe explain patch rebuild unlink link bin outdated audit autoclean check
    create generate-lock-entry import licenses login logout owner policies publish tag team version versions
""".split()
YARN_VALUED = """
    --cwd --mode --package --use-yarnrc --modules-folder --cache-folder --registry --network-timeout
    --network-concurrency --mutex --global-folder --link-folder
""".split()
BUN_KNOWN = """
    add a install i x update run test remove rm pm link unlink outdated audit info why publish patch init create c
    build upgrade repl exec
""".split()
BUN_VALUED = """
    -c --config --cwd --registry --backend --cache-dir --ca --cafile --env-file --concurrent-scripts
    --network-concurrency --omit --linker --minimum-release-age --minimum-release-age-excludes --cpu --os --libc
    -f --filter --catalog
""".split()
PIP_VALUED = """
    -r --requirement -c --constraint -e --editable -t --target --config-settings -i --index-url --extra-index-url
    -f --find-links --platform --python-version --implementation --abi --root --prefix --src --upgrade-strategy
    --build-constraint --no-binary --only-binary --progress-bar --root-user-action --report --log --proxy
    --retries --timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature
    --use-deprecated --keyring-provider --python --resume-retries --uploaded-prior-to --requirements-from-script
    --refresh-package --all-releases --only-final --group
""".split()
PIP_REGISTRY = """-i --index-url --extra-index-url -f --find-links""".split()
UV_VALUED = """
    --directory --project --cache-dir --config-file --color --python -p --allow-insecure-host --bounds --branch
    --rev --tag --config-setting --config-settings-package --constraints -c --default-index --exclude-newer
    --exclude-newer-package --extra --extra-index-url --find-links -f --fork-strategy --group --index
    --index-strategy --index-url -i --keyring-provider --link-mode --marker -m --no-binary-package
    --no-build-isolation-package --no-build-package --no-install-package --no-sources-package --optional --package
    --prerelease --prerelease-package --refresh-package --reinstall-package --requirements -r --resolution
    --script --upgrade-group --upgrade-package --build-constraints -b --editable -e --excludes --no-binary
    --only-binary --output-format --overrides --prefix --python-platform --python-version --target -t
    --torch-backend --env-file --from --with -w --with-editable --with-requirements --with-executables-from
    --no-editable-package
""".split()
UV_REGISTRY = """--index --index-url -i --default-index --extra-index-url --find-links -f""".split()
UV_KNOWN = """
    add pip tool run sync lock remove init tree export venv build publish python cache self version help format
    auth
""".split()
POETRY_VALUED = """
    -g --group --extras --optional --python --platform --markers --source -p --project -c --directory
""".split()
PDM_VALUED = """
    -p --project -l --lockfile --override --venv -k --skip --group -e --editable -c --config-setting
""".split()
PIPX_VALUED = """
    --spec --python --pip-args --suffix -i --index-url --preinstall --include-resources-from --cooldown --app
    --python-args --with
""".split()
CARGO_VALUED = """
    --git --branch --tag --rev --path --base --registry --index --rename --features -f --target --manifest-path -p
    --package --version --vers --root --jobs -j --target-dir --profile --bin --example --color --config -z
    --message-format --lockfile-path --precise
""".split()
GO_VALUED = """
    -c -o -tags -ldflags -gcflags -asmflags -mod -modfile -p -exec -overlay -pgo -pkgdir -toolexec -buildmode
    -compiler -gccgoflags -installsuffix
""".split()
PIP_KNOWN = """
    install download wheel uninstall list show freeze check config cache index inspect hash help debug completion
    lock
""".split()
POETRY_KNOWN = """
    add update install lock sync remove show run build publish init new check config env cache export list search
    self source version debug about help python
""".split()
PDM_KNOWN = """
    add update install sync lock remove list run build publish init info show search config venv cache export
    import fix outdated self use python py
""".split()
PIPX_KNOWN = """
    install install-all inject upgrade upgrade-all upgrade-shared uninstall uninstall-all reinstall reinstall-all
    list interpreter run runpip ensurepath environment completions pin unpin
""".split()
CARGO_KNOWN = """
    add install update build b check c run r test t remove rm uninstall fetch generate-lockfile tree metadata new
    init clean doc fmt clippy publish search vendor fix bench help login logout owner package pkgid yank info
    locate-project report rustc rustdoc verify-project version
""".split()
GO_KNOWN = """
    get install run build mod test vet fmt generate list env version work tool clean doc fix help bug telemetry
""".split()
NPX_VALUED = """-p --package -c --call -w --workspace --registry --prefix --cache --userconfig --loglevel""".split()
DLX_VALUED = """--package -p --allow-build --cpu --os --libc --registry --dir""".split()


def source(name):
    with open(SRC + name, encoding="utf-8") as f:
        return f.read()


def stale():
    """What is not the source this file is a port of, with its sha256 now."""
    out = []
    for (name, function), want in PORTED.items():
        text = source(name)
        if function:
            text = "".join(re.findall(rf"^pub fn {function}\(.*?^}}$|^pub const {function}: [^\n]*;$", text, re.S | re.M))
        got = hashlib.sha256(text.encode()).hexdigest()
        out += [f"{name.partition('/src/')[2]}{f' {function}' if function else ''} (sha256 {got})"] if got != want else []
    return out


@functools.cache
def tables(src):
    """CONFUSABLES, DECOMP and MARKS of derm's generated fold_tables.rs."""
    part = dict(re.findall(r"^pub static (\w+): .*? = &\[\n(.*?)^\];", source(CORE + "fold_tables.rs"), re.S | re.M))

    def char(m):
        return chr(int(m[1], 16)) if m[1] else m[2]

    maps = [{int(a, 16): re.sub(r"\\u\{([0-9a-f]+)\}|\\(.)", char, b)
             for a, b in re.findall(r'\(0x([0-9a-f]+), "((?:[^"\\]|\\.)*)"\)', part[n])} for n in ("CONFUSABLES", "DECOMP")]
    spans = re.findall(r"\(0x([0-9a-f]+), 0x([0-9a-f]+)\)", part["MARKS"])
    return *maps, {c for a, b in spans for c in range(int(a, 16), int(b, 16) + 1)}


GONE = {0xAD, 0x34F, *range(0x200B, 0x2010), *range(0x2060, 0x2065), 0xFEFF, 0x180E}
BLANK = {0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000}


def decoded(text):
    """`\\UXXXXXXXX`, then `\\uXXXX`: a pair of halves is one character, half of one U+FFFD."""
    def whole(m):
        n = int(m[1], 16)
        return chr(n) if n < 0xD800 or 0xE000 <= n < 0x110000 else m[0]

    def units(m):
        s = "".join(chr(int(x, 16)) for x in m[0].split("\\u")[1:])
        s = re.sub("([\ud800-\udbff])([\udc00-\udfff])",
                   lambda p: chr(0x10000 + (ord(p[1]) - 0xD800 << 10) + ord(p[2]) - 0xDC00), s)
        return re.sub("[\ud800-\udfff]", "\ufffd", s)

    text = re.sub(r"\\U([0-9A-Fa-f]{8})", whole, text)
    return re.sub(r"(?:\\u[0-9A-Fa-f]{4})+", units, text)


def folded(text):
    text = decoded(text)
    if text.isascii():
        return text.lower()
    alike, parts, marks = tables(SRC)

    def apart(c):
        s = ord(c) - 0xAC00
        if 0 <= s <= 0xD7A3 - 0xAC00:  # a Hangul syllable
            return chr(0x1100 + s // 588) + chr(0x1161 + s % 588 // 28) + (chr(0x11A7 + s % 28) if s % 28 else "")
        return parts.get(ord(c), c)

    def one(c):
        n = ord(c)
        if n < 0x80 or n in GONE:
            return c if n < 0x80 else ""
        return " " if n in BLANK else chr(n - 0xFEE0) if 0xFF01 <= n <= 0xFF5E else alike.get(n, c)

    @functools.cache
    def fold(c):
        return "".join(one(x) for d in apart(c) if ord(d) not in marks for x in one(d).lower())

    return "".join(map(fold, text))


STDIN, SPACE = "\0stdin\0", " \t\n\v\f\r"
MOST = 8  # records for one call (gate/core.rs:32)


def delimiter(text, n):
    """shell_text.rs `delimiter`: the word after `<<` or `<<-` without its quotes, and where it ends."""
    out, quote = "", None
    while n < len(text):
        c = text[n]
        if quote:
            if c == quote:
                quote = None
            else:
                out += c
        elif c in "'\"":
            quote = c
        elif c == "\\":
            if n + 1 < len(text):
                out += text[n + 1]
                n += 1
        elif c in " \t\n;&|<>()":
            break
        else:
            out += c
        n += 1
    return out, n


def cut_up(text, cut=False, depth=0):
    """shell_text.rs `segments`, each with whether it runs to the end of the
    text. Of a text cut short, a body's last line has no newline the text
    does not have."""
    outer, bodies, pending, quote, start, n = [], [], [], None, True, 0
    while n < len(text):
        c = text[n]
        if quote:
            outer.append(c)
            if quote == '"' and c == "\\" and n + 1 < len(text):
                outer.append(text[n + 1])
                n += 2
                continue
            quote = None if c == quote else quote
            n += 1
            continue
        if c == "\\":
            outer.append(text[n:n + 2])
            n, start = n + 2, False
            continue
        if c == "#" and start:
            end = text.find("\n", n) % (len(text) + 1)
            outer.append(text[n:end])
            n = end
            continue
        if text.startswith("<<<", n):  # a here-string
            while text[n:n + 1] == "<":
                outer.append("<")
                n += 1
            start = True
            continue
        if text.startswith("<<", n):
            at = n + 2 + (text[n + 2:n + 3] == "-")
            while text[at:at + 1] in (" ", "\t"):
                at += 1
            delim, end = delimiter(text, at)
            outer.append(text[n:end])
            pending += [(delim, text[n + 2:n + 3] == "-")] if delim else []
            n, start = end, False
            continue
        if c == "\n" and pending:
            outer.append(c)
            n += 1
            for delim, strip in pending:
                body, whole = [], False
                while n < len(text):
                    end = text.find("\n", n) % (len(text) + 1)
                    line, n = text[n:end], min(end + 1, len(text))
                    if (line.lstrip("\t") if strip else line) == delim:
                        whole = True
                        break
                    body.append(line + "\n" * (end < len(text) or not cut))
                bodies.append(("".join(body), not whole))
            pending, start = [], True
            continue
        if c in "'\"":
            quote = c
        outer.append(c)
        start = c in " \t\n;&|()<>"  # not \r: bash reads it as part of a word
        n += 1
    out = [("".join(outer), not any(last for _, last in bodies))]
    for body, last in bodies:
        out += [(s, last and end) for s, end in cut_up(body, cut, depth + 1)] if depth < 4 else [(body, last)]
        lines = [x.removesuffix("\r") for x in body.split("\n")]  # Rust's str::lines
        lines = lines[:-1] if lines[-1] == "" else lines
        out += [(x, last and k == len(lines) - 1 and not body.endswith("\n")) for k, x in enumerate(lines)]
    return out


def segments(text):
    """shell_text.rs `segments`: the text without its here-document bodies,
    then every body, then every body line."""
    return [s for s, _ in cut_up(text)]


def commands(text, cut=False):
    """Simple commands, each a list of words (parse.rs `commands`): of each
    segment, split on its own. Of a text cut short, without the last of what
    runs to the cut: more of it may follow."""
    return [c for s, end in cut_up(text, cut) for c in commands_in(s, cut and end)]


def commands_in(text, cut=False):
    """parse.rs `commands_in`: one segment's simple commands. Of a text cut
    short, without the last."""
    out, words, word, quote, skip, n = [], [], None, None, False, 0

    def end_word():
        nonlocal word, skip
        if word is not None:
            if not skip:
                words.append(word)
            skip = False
        word = None

    def end():
        nonlocal words, skip
        end_word()
        if words:
            out.append(words)
        words, skip = [], False

    while n < len(text):
        c = text[n]
        if quote:
            if c == quote:
                quote = None
            elif quote == '"' and c == "\\" and text[n + 1:n + 2] in ("$", "`", '"', "\\", "\n"):
                word += text[n + 1].strip("\n")
                n += 1
            else:
                word += c
        elif c == "\\":  # escapes the next character; a backslash-newline joins lines
            if text[n + 1:n + 2] != "\n":
                word = (word or "") + (text[n + 1:n + 2] or c)
            n += 1
        elif c in "'\"":
            quote, word = c, word or ""
        elif c == "#" and word is None:
            while n < len(text) and text[n] != "\n":
                n += 1
            if n == len(text) and cut:
                return out
            end()
        elif c in ";&|()\n\r":
            end()
        elif c in "<>":
            if word and re.fullmatch("[0-9]+", word):
                word = None
            end_word()
            while text[n + 1:n + 2] in (">", "<", "&", "|"):
                n += 1
            skip = True
        elif c in " \t\v\f":
            end_word()
        else:
            word = (word or "") + c
        n += 1
    if not cut:
        end()
    return out


def is_assignment(w):
    return bool(re.match(r"[a-z_][a-z0-9_]*=", w))


def base(w):
    return w.rpartition("/")[2].removesuffix(".exe").removesuffix(".cmd")


def versioned(w, stem):
    return bool(re.fullmatch(stem + r"([0-9]+(\.[0-9]+)?)?", w))


def is_head(w):
    b = base(w)
    return b in WRAPPERS + MANAGER_HEADS + SHELLS or versioned(b, "pip") or versioned(b, "python")


def read(text, cut=False):
    """Every install in the text, in order: {manager, form, global, packages, unseen}."""
    out = []
    for words in commands(text, cut):
        command(words, 0, out)
    return out


def walk(text, depth, out):
    for words in commands(text) if depth <= 4 else ():
        command(words, depth, out)


def command(words, depth, out):
    stdin = False
    for _ in range(16):
        while words and is_assignment(words[0]):
            words = words[1:]
        if not words:
            return None
        head, rest = base(words[0]), words[1:]
        if head == "env":
            at = next((n for n, w in enumerate(rest) if w in ("-s", "--split-string") or w.startswith("--split-string=")), None)
            if at is not None:
                own = [rest[at].removeprefix("--split-string=")] if "=" in rest[at] else rest[at + 1:at + 2]
                return walk(own[0], depth + 1, out) if own else None
        if head == "eval":
            return walk(" ".join(rest), depth + 1, out)
        if head in SHELLS:
            text = shell_string(rest)
            return None if text is None else walk(text, depth + 1, out)
        if head not in WRAPPERS:
            break
        at = next((n for n, w in enumerate(rest) if not is_assignment(w) and is_head(w)), None)
        if at is None:
            return None
        words = rest[at:] + [STDIN] * (head == "xargs")
        stdin = stdin or head == "xargs"
    before = len(out)
    manager(words, depth, out)
    for x in out[before:] if stdin else ():
        x["unseen"] += [] if "stdin" in x["unseen"] else ["stdin"]
    return None


def shell_string(words):
    n = 0
    while n < len(words):
        w = words[n]
        if w == "--" or not w.startswith("-"):
            return None
        if re.fullmatch("-[a-z]*c[a-z]*", w):
            return words[n + 1] if n + 1 < len(words) else None
        n += 2 if w == "-o" else 1
    return None


def python_module(words):
    for n, w in enumerate(words):
        if w == "-m":
            return (words[n + 1], words[n + 2:]) if n + 1 < len(words) else None
        if w.startswith("-m"):
            return w[2:], words[n + 1:]
        if w in ("-c", "--"):
            return None
        if not w.startswith("-") and not (n and words[n - 1] in ("-w", "-x")):
            return None
    return None


def manager(words, depth, out):
    head, rest = base(words[0]), words[1:]
    if versioned(head, "python") or head == "py":
        module, rest = python_module(rest) or ("", [])
        head = module if module in ("uv", "pipx") or versioned(module, "pip") else ""
    if versioned(head, "pip"):
        head = "pip"
    run = {"npm": functools.partial(npm, depth=depth), "npx": functools.partial(npx, depth=depth), "pnpm": pnpm, "pn": pnpm,
           "pnpx": functools.partial(dlx, "pnpm"), "pnx": functools.partial(dlx, "pnpm"), "yarn": yarn, "yarnpkg": yarn,
           "bun": bun, "bunx": bunx, "uv": uv, "uvx": uv_run, "poetry": poetry, "pdm": pdm, "pipx": pipx, "cargo": cargo,
           "go": go, "pip": pip}.get(head)
    out += run(rest) if run else []


# --- Specs: (name, version), or why derm does not name it ---


def version_of(v):
    """The version, None for none, False for what derm does not take for one."""
    return (bool(re.fullmatch(r"[a-z0-9.^~<>=!*+_, -]{1,64}", v)) and v) if v else None


def url(s):
    return s.startswith("git@") or bool(re.match(r"[a-z][a-z0-9+.-]*://", s))


def path(s):
    return s.startswith((".", "/", "~", "file:")) or s.endswith((".tgz", ".tar.gz", ".tar", ".zip", ".whl"))


def npm_spec(s):
    if s.startswith(("git+", "github:", "gitlab:", "bitbucket:", "gist:")):
        return "git"
    if url(s):
        return "url"
    if path(s) or s.startswith(("workspace:", "link:", "portal:", "patch:")):
        return "path"
    at = s.find("@", 1)
    name, range_ = (s, "") if at < 0 else (s[:at], s[at + 1:])
    if range_.startswith("npm:"):
        return npm_spec(range_[4:])
    if range_.startswith(("git", "http", "file:")) or "/" in range_:
        return "path" if range_.startswith("file:") else "git"
    if not re.fullmatch(r"(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*", name):
        return "git" if re.fullmatch(r"[a-z0-9._-]+/[a-z0-9._-]+", s.partition("#")[0]) else "spec"
    version = version_of(range_)
    return "spec" if version is False else (name[:214], version)


def pypi_spec(s, poetry_at=False):
    if s.startswith(("git+", "hg+", "svn+", "bzr+")):
        return "git"
    if url(s) or path(s):
        return "url" if url(s) else "path"
    m = re.fullmatch(r"([a-z0-9][a-z0-9._-]*+)(?:\[[a-z0-9._, -]*\]|(?!\[))(.*)", s, re.S)
    if not m or re.search("[._-]$", m[1]):
        return "spec"
    name, rest = re.sub("[-_.]+", "-", m[1]), m[2].strip(SPACE)
    if rest.startswith("@"):
        if not poetry_at:
            return "url"
        rest = rest[1:].strip(SPACE)
    if ";" in rest:
        rest = rest.partition(";")[0].strip(SPACE)
    version = version_of(rest.removeprefix("===") if rest.startswith("===") else rest.removeprefix("=="))
    return "spec" if version is False else (name, version)


def crate_spec(s):
    if url(s) or path(s):
        return "url" if url(s) else "path"
    name, _, range_ = s.partition("@")
    version = version_of(range_.removeprefix("="))
    return (name, version) if re.fullmatch("[a-z0-9_-]{1,64}", name) and version is not False else "spec"


def go_spec(s):
    name, _, range_ = s.partition("@")
    if s in (".", "all", "...") or s.startswith(("./", "../", "/")) or range_ == "none":
        return None
    name, version = name.removesuffix("/..."), version_of(range_)
    good = re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+(/[a-z0-9._~+-]+)*", name)
    return (name, version) if good and version is not False else "spec"


# --- Words into options and the rest ---


class Args:
    def __init__(self, words, valued, first=False):
        self.plain, self.values, self.flags, self.after, n = [], [], [], [], 0
        while n < len(words):
            w = words[n]
            n += 1
            if w == "--" or not w.startswith("-") or w == "-":
                if w != "--":
                    self.plain.append(w)
                if w == "--" or first:
                    self.after = words[n:]
                    break
            elif "=" in w:
                self.values.append(tuple(w.split("=", 1)))
            elif w in valued and n < len(words):
                self.values.append((w, words[n]))
                n += 1
            else:
                self.flags.append(w)

    def of(self, *names):
        return [v for n in names for k, v in self.values if k == n]

    def has(self, *names):
        return any(n in self.flags or self.of(n) for n in names)


def subcommand(words, known, valued):
    """The first word that is one of `known`, and the words without it."""
    n = 0
    while n < len(words):
        w = words[n]
        if w == "--":
            break
        if w.startswith("-"):
            n += w in valued and "=" not in w
        elif w in known:
            return w, words[:n] + words[n + 1:]
        n += 1
    return None, []


def join_at(words):
    """`name @ url` is one spec."""
    out, n = [], 0
    while n < len(words):
        three = words[n + 1:n + 2] == ["@"] and n + 2 < len(words)
        out.append(f"{words[n]} @ {words[n + 2]}" if three else words[n])
        n += 3 if three else 1
    return out


def install(manager_, specs, spec, unseen=(), form="add", everywhere=False):
    out = {"manager": manager_, "form": form, "global": everywhere, "packages": [], "unseen": list(unseen)}
    for s in specs:
        got = "stdin" if s == STDIN else spec(s)
        if isinstance(got, tuple):
            out["packages"].append(got)
        elif got and got not in out["unseen"]:
            out["unseen"].append(got)
    return [out]


def flagged(a, **names):
    return [k for k, v in names.items() if a.has(*v)]


REGISTRY = ("--registry",)


def npm(words, depth):
    name, rest = subcommand(words, NPM_INSTALL + NPM_UPDATE + NPM_EXEC + NPM_OTHER, NPM_VALUED)
    if name in NPM_EXEC:
        return npx(rest, depth)
    return npm_like("npm", name, rest, NPM_VALUED, NPM_INSTALL, NPM_UPDATE)


def npm_like(manager_, name, rest, valued, add, update, registry=REGISTRY, everywhere=False):
    a = Args(rest, valued)
    everywhere = everywhere or (manager_ != "yarn" and a.has("-g", "--global"))
    if name in update or (name in add and a.plain):
        own = ["update"] * (name in update) + flagged(a, registry=REGISTRY if name in add else registry)
        return install(manager_, a.plain, npm_spec, own, everywhere=everywhere)
    return []


def npx(words, depth):
    a, out = Args(words, NPX_VALUED, first=True), []
    call = a.of("-c", "--call")
    for c in call:
        walk(c, depth + 1, out)
    first = (a.plain + [w for w in a.after if not w.startswith("-")])[:1]
    specs = a.of("-p", "--package") or (first if not call else [])
    return out + (install("npm", specs, npm_spec, flagged(a, registry=REGISTRY), "run") if specs else [])


def pnpm(words):
    name, rest = subcommand(words, PNPM_ADD + PNPM_UPDATE + PNPM_OTHER, PNPM_VALUED)
    return dlx("pnpm", rest) if name == "dlx" else npm_like("pnpm", name, rest, PNPM_VALUED, PNPM_ADD, PNPM_UPDATE)


def dlx(manager_, words):
    a = Args(words, DLX_VALUED, first=True)
    first = a.plain[:1]
    if first and a.has("-c", "--shell-mode"):
        first = [w for c in commands(first[0])[:1] for w in c[:1]]
    specs = a.of("--package", "-p") or first
    return install(manager_, specs, npm_spec, flagged(a, registry=REGISTRY), "run") if specs else []


def yarn(words, everywhere=False):
    name, rest = subcommand(words, YARN_KNOWN, YARN_VALUED)
    if name == "dlx":
        return dlx("yarn", rest)
    if name == "workspace":
        return yarn(Args(rest, YARN_VALUED, first=True).after, everywhere)
    if name == "global":
        return yarn(rest, True)
    return npm_like("yarn", name, rest, YARN_VALUED, ("add",), ("up", "upgrade"), (), everywhere)


def bun(words):
    name, rest = subcommand(words, BUN_KNOWN, BUN_VALUED)
    return bunx(rest) if name == "x" else npm_like("bun", name, rest, BUN_VALUED, ("add", "a", "install", "i"), ("update",), ())


def bunx(words):
    a = Args(words, BUN_VALUED + ["-p", "--package"], first=True)
    specs = a.of("-p", "--package") or a.plain[:1]
    return install("bun", specs, npm_spec, flagged(a, registry=REGISTRY), "run") if specs else []


def pypi(manager_, a, registry, requirements, editable=("-e", "--editable")):
    """An install that names something, or an option that stands for it."""
    unseen, specs = flagged(a, registry=registry, requirements=requirements, path=editable), join_at(a.plain)
    return install(manager_, specs, pypi_spec, unseen) if specs or unseen else []


def pip(words):
    name, rest = subcommand(words, PIP_KNOWN, PIP_VALUED)
    needs = ("-r", "--requirement", "--requirements-from-script", "--group")
    return pypi("pip", Args(rest, PIP_VALUED), PIP_REGISTRY, needs) if name == "install" else []


def uv(words):
    name, rest = subcommand(words, UV_KNOWN, UV_VALUED)
    if name == "pip":
        name, rest = subcommand(rest, "install sync compile uninstall list show freeze check tree".split(), UV_VALUED)
        return pypi("uv", Args(rest, UV_VALUED), UV_REGISTRY, ("-r", "--requirements")) if name == "install" else []
    if name == "tool":
        name, rest = subcommand(rest, "run install upgrade list uninstall update-shell dir".split(), UV_VALUED)
        if name == "install":
            a = Args(rest, UV_VALUED)
            own = flagged(a, registry=UV_REGISTRY, requirements=("--with-requirements",), path=("--with-editable",))
            specs = join_at(a.plain) + a.of("--with", "-w", "--with-executables-from")
            return install("uv", specs, pypi_spec, own, everywhere=True)
        return uv_run(rest) if name == "run" else \
            install("uv", [], pypi_spec, ["update"], everywhere=True) if name == "upgrade" else []
    a, out = Args(rest, UV_VALUED), []
    if name == "add":
        return pypi("uv", a, UV_REGISTRY, ("-r", "--requirements"))
    if name in ("sync", "lock", "run") and a.has("-u", "--upgrade", "--upgrade-package"):
        out += install("uv", [], pypi_spec, ["update"])
    withs, needs = a.of("--with", "-w"), flagged(a, requirements=("--with-requirements",))
    if name == "run" and (withs or needs):
        out += install("uv", withs, pypi_spec, needs + flagged(a, registry=UV_REGISTRY), "run")
    return out


def uv_run(words):
    a = Args(words, UV_VALUED, first=True)
    specs = a.of("--from") or [f if " @ " in f else f.replace("@", "==", 1) for f in a.plain[:1]]
    specs += a.of("--with", "-w")
    own = flagged(a, registry=UV_REGISTRY, requirements=("--with-requirements",), path=("--with-editable",))
    return install("uv", specs, pypi_spec, own, "run") if specs else []


def poetry(words):
    name, rest = subcommand(words, POETRY_KNOWN, POETRY_VALUED)
    a, spec = Args(rest, POETRY_VALUED), functools.partial(pypi_spec, poetry_at=True)
    source = flagged(a, registry=("--source",))
    if name == "update" or (name == "add" and a.plain):
        return install("poetry", a.plain, spec, ["update"] * (name == "update") + source)
    if name == "self":
        name, rest = subcommand(rest, ("add", "update", "install"), POETRY_VALUED)
        return install("poetry", Args(rest, POETRY_VALUED).plain, spec) if name == "add" else []
    return []


def pdm(words):
    name, rest = subcommand(words, PDM_KNOWN, PDM_VALUED)
    a = Args(rest, PDM_VALUED)
    own = flagged(a, path=("-e", "--editable"))
    if name == "add" and (a.plain or own):
        return install("pdm", a.plain, pypi_spec, own)
    return install("pdm", a.plain, pypi_spec, ["update"]) if name == "update" else []


def pipx(words):
    name, rest = subcommand(words, PIPX_KNOWN, PIPX_VALUED)
    a = Args(rest, PIPX_VALUED, first=name == "run")
    own = flagged(a, registry=("-i", "--index-url"), spec=("--pip-args",))
    if name == "install":
        return install("pipx", a.plain + a.of("--preinstall"), pypi_spec, own, everywhere=True)
    if name == "inject":
        return install("pipx", a.plain[1:], pypi_spec, own, everywhere=True)
    if name == "run":
        return install("pipx", (a.of("--spec") or a.plain[:1]) + a.of("--with"), pypi_spec, own, "run")
    return install("pipx", [], pypi_spec, ["update"], everywhere=True) if name in ("upgrade", "upgrade-all") else []


def cargo(words):
    name, rest = subcommand(words, CARGO_KNOWN, CARGO_VALUED)
    a = Args(rest, CARGO_VALUED)
    own = flagged(a, git=("--git",), path=("--path",), registry=("--registry", "--index"))
    if name == "add" and (a.plain or own):
        return install("cargo", a.plain, crate_spec, own)
    if name == "install" and (a.plain or own):
        version = a.of("--version", "--vers")[:1]
        specs = [f"{p}@{version[0]}" if version and "@" not in p else p for p in a.plain]
        return install("cargo", specs, crate_spec, own, everywhere=True)
    if name == "update":
        named, precise = a.of("-p", "--package"), a.of("--precise")[:1]
        specs = [f"{n}@{precise[0]}" if precise else n for n in named] + a.plain
        return install("cargo", specs, crate_spec, [] if precise and named else ["update"])
    return []


def go(words):
    name, rest = subcommand(words, GO_KNOWN, GO_VALUED + ["-covermode", "-coverpkg"])
    a, out = Args(rest, GO_VALUED), []
    if name == "get":
        out = install("go", a.plain, go_spec, flagged(a, update=("-u",)))
    if name in ("install", "run"):
        own = [p for p in (a.plain[:1] if name == "run" else a.plain) if "@" in p]
        out = install("go", own, go_spec, (), "run" if name == "run" else "add", name == "install") if own else []
    return [x for x in out if x["packages"] or x["unseen"]]


# --- What else the judge needs of derm's source: the preset root installed, and what taints a chat ---

ECOSYSTEM = {**dict.fromkeys(("npm", "pnpm", "yarn", "bun"), "npm"),
             **dict.fromkeys(("pip", "uv", "poetry", "pdm", "pipx"), "PyPI"), "cargo": "crates.io", "go": "Go"}


@functools.cache
def preset_of(src):
    return json.loads(source(CLI + "setup/presets/workspace-write.json"))["policy"]


def preset():
    return preset_of(SRC)


@functools.cache
def nobody_of(src):
    text, quoted = source(CLI + "gate/core.rs"), r'"((?:[^"\\]|\\.)*)"'
    body = re.search(r"^pub fn resolve_ask\(.*?^}$", text, re.S | re.M)
    deny = body and re.search(r"by: By::None, \.\. } => {(?:(?!=>).)*?"
                              rf"AskResolution::Deny\(format!\(\s*{quoted},\s*answer\.reason",
                              body[0], re.S)
    if not deny or not deny[1].startswith("{}"):
        raise ValueError("derm's gate/core.rs does not say in one place how a refused ask's reason ends: update nobody_of")
    pick = re.search(r"let \(([\w, ]+)\) = if super::daemon::account_chat\(\) {\s*\(([\w, ]+)\)", body[0])
    account = dict(zip(pick[1].split(", "), pick[2].split(", "), strict=True)) if pick else {}

    def const(m):
        own = re.findall(rf"^(?:pub )?const {account.get(m[1], m[1])}: &str =\s*{quoted};", text, re.S | re.M)
        if len(own) != 1:
            raise ValueError(f"derm's gate/core.rs ends a refused ask's reason with {m[0]}, not one text: update nobody_of")
        return own[0]

    out = re.sub(r"\{(\w*)\}", const, deny[1][2:])
    return re.sub(r"\\(?:\n\s*|(.))", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]) or "", out)


@functools.cache
def gate_source(src):
    """(derm's line for the gate hook, for the result hook, what it puts for
    {bridge} or None, the two timeouts) as `codex_gate_args` writes them. Two
    forms: the lines built in `codex_gate_args` itself, and derm main
    0348587d's (8b5475e2), where it calls `codex_hook_lines(derm, named)` with
    `None` or `bridge.map(|b| [flag, b])`, and that puts `named` into both
    lines as a flag and a path. Lane G2b (ccedba2a) moved both functions,
    unchanged, from project.rs to codex_gate.rs; one of the two files has them."""
    quoted = r'"((?:[^"\\]|\\.)*)"'
    form = "derm's project.rs no longer writes Codex's hooks as gate_source reads them: update gate_source"

    def body(fn, vis):
        found = [m[0] for n in ("project.rs", "codex_gate.rs") if os.path.exists(SRC + CLI + "run/user/" + n)
                 for m in [re.search(rf"^{vis}fn {fn}\(.*?^}}$", source(CLI + "run/user/" + n), re.S | re.M)] if m]
        if len(found) > 1:
            raise ValueError(form)
        return re.sub(r"^\s*//.*$", "", found[0], flags=re.M) if found else ""

    code = body("codex_gate_args", r"pub\(crate\) ")
    call = re.findall(r"let events = codex_hook_lines\(derm, (None|bridge\.map\(\|b\| \[(\"[^\"]*\"), b\]\))\)\?;",
                      code)
    name = "named" if call else "bridge"
    if call:
        code = body("codex_hook_lines", r"(?:pub\(crate\) )?")
    pre, post = (re.findall(rf"let {n} = format!\(\s*{quoted}\s*,?\s*\);", code, re.S) for n in ("pre", "post"))
    if call:
        named = re.findall(rf"let named = named\.map_or_else\(String::new, \|\[flag, path\]\| format!\({quoted}\)\);",
                           code)
        ok = len(call) == 1 and len(named) == 1 and sorted(re.findall(r"\{\w*\}", named[0])) == ["{flag}", "{path}"]
        flag = call[0][1] and re.sub(r"\\(.)", r"\1", call[0][1][1:-1])
        own = [named[0].replace("{flag}", flag).replace("{path}", "{b}")] if ok and flag else []
        if not ok or re.search(r"[{}]", flag):
            raise ValueError(form)
    else:
        own = re.findall(rf"let bridge = bridge\.map_or_else\(String::new, \|b\| format!\({quoted}\)\);", code)
    waits = [int(x) for x in re.findall(r"_tool_use\", (?:pre|post), (\d+)(?:u64)?\)", code)]
    shape = len(waits), [x.count("{" + name + "}") for x in (*pre, *post)], len(own), "bridge" in code
    if call and shape[:2] == (2, [1, 1]):
        lines = [x.replace("{named}", "{bridge}") for x in (*pre, *post)]
    elif not call and shape in ((2, [0, 0], 0, False), (2, [1, 1], 1, True)):
        lines = [*pre, *post]
    else:
        raise ValueError(form)
    own = re.sub(r"\\(.)", r"\1", own[0]) if own else None
    return *(re.sub(r"\\(.)", r"\1", x) for x in lines), own, waits


def bridged():
    """Whether the derm under test names the chat's bridge folder in its Codex hooks' arguments."""
    return gate_source(SRC)[2] is not None


def gate_lines(derm, bridge):
    """The two command lines derm gives Codex for its hooks, whole."""
    *lines, own, _ = gate_source(SRC)
    more = own.replace("{b}", bridge) if own else ""
    return [re.sub(r"\{\{|\}\}", lambda m: m[0][0], x.replace("{derm}", derm).replace("{bridge}", more)) for x in lines]


def nobody():
    """What derm puts after the reason of an ask that nobody could answer, in
    an account chat: read from the derm under test, whole, since its words
    still change. Text this cannot read stops tapcmp; it is never left open."""
    return nobody_of(SRC)


@functools.cache
def lists_of(src):
    """The lists of names derm goes by, from its source."""
    out = {}
    for name in (CORE + "policy.rs", CLI + "gate/taint/paths.rs", CLI + "gate/taint/shell.rs",
                 "/crates/derm-tap/src/results/kinds.rs"):
        for k, v in re.findall(r"^(?:pub )?const (\w+): &\[&str\] = &\[(.*?)\];", source(name), re.S | re.M):
            out[k] = re.findall(r'"([^"]*)"', re.sub(r"^\s*//.*$", "", v, flags=re.M))
    return out


def untrusted(tool):
    """kinds.rs `untrusted`: why a tool's result is, or None."""
    x = lists_of(SRC)
    if tool in x["METADATA_TOOLS"]:
        return None
    if "/" in tool or tool in x["MCP_RESOURCE_TOOLS"]:
        return "mcp"
    return "web" if tool in x["FETCH_TOOLS"] else None if tool in x["SHELL_TOOLS"] + x["LOCAL_TOOLS"] else "unknown-tool"


def may_mark(text, kind):
    """Whether derm could take a command for a fetch, or for a read of a
    secret: it needs a fetching program's name, or a path with a secret's. An
    encoded PowerShell command hides either."""
    x, t = lists_of(SRC), re.sub("[\"']", "", folded(text))
    if re.search("powershell|pwsh", t):
        return True
    if kind == "web":
        return bool(re.search(rf"(?<![\w.-])({'|'.join(x['FETCHERS'])})(?![\w:-])", t.replace("\\", "")))
    last = [*x["SECRET_NAMES"], *(d.rpartition("/")[2] for d in x["SECRET_DIRS"]), ".env"]
    secret = re.compile(rf"(^|[/\\~$.])({'|'.join(map(re.escape, last))})(?![\w-])")
    return any(("/" in w or "\\" in w or w[0] in ".~$") and secret.search(w)
               for w in re.split(r"[\s;&|()<>=:]+", t) if w)


SEARCHES = ("cat", "echo", "grep", "ls", "man", "printf", "rg", "which")  # run nothing that their words name


def marked(text):
    """(the kind of mark derm makes for this command, or None; whether that is
    sure). Sure without derm's whole reader (gate/taint/shell.rs): no text
    that could be one; a fetch by a command's own name of a web address; a
    plain path under a secret's name; a fetching program that is only a word
    of a search. Anything else that could be one is not sure (C22Y-1)."""
    x, t = lists_of(SRC), folded(text)
    own = [c for c in commands(t) if c] if not re.search(r"<<|[$`\\]", t) else []
    web = re.compile(r"https?://(?!127\.|0\.|localhost)([a-z0-9-]+[.])+(?!localhost)[a-z0-9]+(:[0-9]+)?(/[a-z0-9./_-]*)?")
    if any(base(c[0]) in x["FETCHERS"] and any(map(web.fullmatch, c[1:])) for c in own):
        return "web", True
    if may_mark(text, "web") and not (own and all(c[0] in SEARCHES or not may_mark(" ".join(c), "web") for c in own)):
        return "web", False
    if not may_mark(text, "secret"):
        return None, True
    for w in (w for c in own for w in c if re.fullmatch("(~?/[a-z0-9._-]+)+", w) and "/../" not in w + "/"):
        if w.rpartition("/")[2] in [*x["SECRET_NAMES"], ".env"] or any(f"/{d}/" in w + "/" for d in x["SECRET_DIRS"]):
            return "secret", True
    return "secret", False
