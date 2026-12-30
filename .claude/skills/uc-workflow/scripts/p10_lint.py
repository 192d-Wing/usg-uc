#!/usr/bin/env python3
"""Power of Ten lint gate: clippy hits on the lines a change adds or edits.

usage: p10_lint.py [--base main] [--all] [--target-dir DIR]

Run it inside the checkout under review. It compares the working tree, untracked
files included, with the merge base of --base and HEAD. Only production code
counts: tests, benches and examples are left out.

Exit status: 0 no hits on changed lines, 1 hits, 2 the lint could not run. A
status of 2 means the gate did NOT RUN; it is never a pass.

It lints only the packages with changed files, or the whole workspace with --all,
with all features. Build output goes to DIR, target/p10 by default, and can take
several GB; later runs reuse it. The sources of the checkout are never changed.
"""
import argparse, collections, json, os, re, subprocess, sys

# rule of references/power-of-ten.md -> lints
LINTS = {
    1: ["unconditional_recursion"],
    2: ["clippy::maybe_infinite_iter", "clippy::infinite_loop"],
    3: ["clippy::large_stack_arrays"],
    4: ["clippy::too_many_lines"],
    5: ["clippy::unwrap_used", "clippy::expect_used", "clippy::panic", "clippy::unreachable",
        "clippy::todo", "clippy::unimplemented", "clippy::indexing_slicing",
        "clippy::arithmetic_side_effects", "clippy::cast_possible_truncation"],
    7: ["unused_must_use", "clippy::let_underscore_must_use"],
    9: ["clippy::undocumented_unsafe_blocks", "clippy::multiple_unsafe_ops_per_block"],
    10: ["clippy::allow_attributes_without_reason"],
}
RULE = {lint: rule for rule, lints in LINTS.items() for lint in lints}
MAX_LINES = 60
# added lines that no lint judges, for the reviewer to read
READ = {
    1: r"\basync_recursion\b",
    2: r"\b(loop|while)\b|\b(repeat|repeat_with|cycle|successors)\(",
    3: r"\bunbounded(_channel)?\(|\b(tokio::)?spawn\(|\b(HashMap|BTreeMap|VecDeque|Vec|HashSet)::new\(",
    6: r"(?<!')\bstatic\b|\b(thread_local|lazy_static)!|\b(OnceLock|LazyLock)\b",
    7: r"\.ok\(\);|\blet _ =",
    8: r"\bmacro_rules!|#\[proc_macro|#!?\[cfg(_attr)?\(",
    9: r"\bunsafe\b|\btransmute\b|\*(mut|const) |\bdyn\b|[^\w]fn\(",
    10: r"#!?\[allow\(",
}
TEST = re.compile(r"(^|/)(tests|benches|examples|fuzz|[\w-]+-integration-tests)/|(^|/)(\w+_)?tests?\.rs$")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def test_lines(path):
    """Numbers of the lines in top-level `#[cfg(test)] mod name { ... }` blocks"""
    out, inside, pending = set(), False, False
    with open(path, encoding="utf-8") as f:
        for n, text in enumerate(f.read().splitlines(), 1):
            if pending and re.match(r"(pub(\(.*\))? )?mod \w+ \{$", text):
                inside = True
            pending = text == "#[cfg(test)]" or (pending and text.startswith("#["))
            if inside or pending:
                out.add(n)
            if text == "}":
                inside = False
    return out


def changed_lines(base):
    """path -> {line number: text} of added or edited lines"""
    out, path, line = collections.defaultdict(dict), None, 0
    for row in git("diff", "-U0", "--no-color", "--no-ext-diff", "--src-prefix=a/",
                   "--dst-prefix=b/", base, "--", "*.rs").splitlines():
        if row.startswith("+++ "):
            path = row[6:] if row.startswith("+++ b/") else None
        elif row.startswith("@@"):
            line = int(re.search(r"\+(\d+)", row)[1])
        elif row.startswith("+") and path:
            out[path][line] = row[1:]
            line += 1
    for path in git("ls-files", "-oz", "--exclude-standard", "--", "*.rs").split("\0"):
        if path:
            with open(path, encoding="utf-8") as f:
                out[path] = dict(enumerate(f.read().splitlines(), 1))
    changed = {}
    for path, lines in out.items():
        if not TEST.search(path):
            skip = test_lines(path)
            lines = {n: text for n, text in lines.items()
                     if n not in skip and text.strip()}
            if lines:
                changed[path] = lines
    return changed


def packages(paths):
    """Names of the workspace packages that own `paths`"""
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        check=True, capture_output=True, text=True).stdout)
    dirs = {os.path.relpath(os.path.dirname(p["manifest_path"]), meta["workspace_root"]) + "/":
            p["name"] for p in meta["packages"]}
    return sorted({name for d, name in dirs.items() if any(p.startswith(d) for p in paths)})


def clippy(target_dir, scope):
    """All diagnostics of LINTS as (rule, lint, path, first line, last line, message)

    `scope` is the list of cargo arguments that select packages.
    """
    conf = os.path.join(target_dir, "p10-conf")
    os.makedirs(conf, exist_ok=True)
    with open(os.path.join(conf, "clippy.toml"), "w", encoding="utf-8") as f:
        f.write(f"too-many-lines-threshold = {MAX_LINES}\n")
    cmd = ["cargo", "clippy", "--locked", *scope, "--all-features",
           "--message-format", "json", "--",
           "--cap-lints", "warn"]  # a denied lint must not hide the others
    # --force-warn: the source has many `allow`s, some for a whole crate, that would
    # hide a new hit
    cmd += [arg for lint in RULE for arg in ("--force-warn", lint)]
    env = dict(os.environ, CLIPPY_CONF_DIR=conf,
               CARGO_TARGET_DIR=target_dir, CARGO_PROFILE_DEV_DEBUG="0")
    try:
        run = subprocess.run(cmd, env=env, text=True, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    except FileNotFoundError as err:
        print(err, file=sys.stderr)
        return None
    if run.returncode != 0:
        print(run.stderr[-3000:], file=sys.stderr)
        return None
    hits = set()
    for row in run.stdout.splitlines():
        msg = json.loads(row) if row.startswith("{") else {}
        if msg.get("reason") != "compiler-message":
            continue
        msg = msg["message"]
        lint = (msg.get("code") or {}).get("code")
        for span in msg["spans"]:
            path = os.path.normpath(span["file_name"])
            if lint in RULE and span["is_primary"] \
                    and not os.path.isabs(path) and not TEST.search(path):
                hits.add((RULE[lint], lint, path, span["line_start"],
                          span["line_end"], msg["message"]))
    return sorted(hits)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="main")
    parser.add_argument("--all", action="store_true", help="count the hits in the whole tree")
    parser.add_argument("--target-dir", default=None)
    args = parser.parse_args()
    os.chdir(git("rev-parse", "--show-toplevel").strip())
    base = git("merge-base", args.base, "HEAD").strip()
    changed = changed_lines(base)
    print(f"base {base[:12]}, {len(changed)} production Rust files changed")
    if not changed and not args.all:
        print("P10 LINT: PASS (no production Rust changed)")
        return 0

    scope = ["--workspace"]
    if not args.all:
        scope = [arg for name in packages(changed) for arg in ("-p", name)]
        if not scope:
            print("P10 LINT: NOT RUN (the changed files belong to no workspace package)")
            return 2
    hits = clippy(os.path.abspath(args.target_dir or "target/p10"), scope)
    if hits is None:
        print("P10 LINT: NOT RUN (clippy failed)")
        return 2
    if args.all:
        for (rule, lint), n in sorted(collections.Counter(h[:2] for h in hits).items()):
            print(f"  rule {rule:2}  {n:4}  {lint}")
    new = [h for h in hits if any(h[3] <= n <= h[4] for n in changed.get(h[2], ()))]
    print(f"\n== Hits on changed lines: {len(new)}")
    for rule, lint, path, first, _, message in new:
        print(f"  rule {rule:2}  {path}:{first}  {lint}: {message}")
    print("\n== Changed lines to read (no verdict)")
    for path, lines in sorted(changed.items()):
        for n, text in sorted(lines.items()):
            code = re.sub(r'"[^"]*("|\\?$)', '""', text).split("//")[0]
            for rule, pattern in READ.items():
                if re.search(pattern, code):
                    print(f"  rule {rule:2}  {path}:{n}  {text.strip()[:100]}")
    print(f"\nP10 LINT: {'HITS ' + str(len(new)) if new else 'PASS'}")
    return 1 if new else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as err:
        print(err.stderr or err, file=sys.stderr)
        print("P10 LINT: NOT RUN")
        sys.exit(2)
