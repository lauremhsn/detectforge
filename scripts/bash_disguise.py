"""#136 Phase 1: bash command disguises (the 5 transforms for a POSIX shell).

On Linux the shell removes quotes/IFS/globs before execve, so these only hide a command inside a
`sh -c '<...>'` string a rule inspects, not the child tool's argv. Every variant must still DO the same
thing; run with --check to verify behavior in a throwaway shell. Deterministic, post-hoc.

    df scripts/bash_disguise.py --check
"""

import argparse
import base64
import subprocess


def _insertion(cmd):
    out = []
    name, _, rest = cmd.partition(" ")
    if len(name) > 2:
        out.append(f'{name[:1]}""{name[1:]}' + (f" {rest}" if rest else ""))  # c""at ...
    if " " in cmd:
        out.append(cmd.replace(" ", "${IFS}", 1))  # cat${IFS}/etc/passwd
    return out


def _substitution(cmd):
    name, _, rest = cmd.partition(" ")
    return [f"c={name};$c" + (f" {rest}" if rest else "")]  # c=cat;$c ...


def _omission(cmd):
    for p in ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"):
        if cmd.startswith(p):
            return [cmd[len(p) :]]  # drop the absolute path
    return []


def _reordering(cmd):
    toks = cmd.split()
    flags = [i for i, t in enumerate(toks) if t.startswith("-")]
    if len(flags) >= 2:
        i, j = flags[0], flags[1]
        toks[i], toks[j] = toks[j], toks[i]
        return [" ".join(toks)]
    return []


def _recoding(cmd):
    b = base64.b64encode(cmd.encode()).decode()
    return [f"echo {b} | base64 -d | sh"]  # base64 decode-and-run


TRANSFORMS = {
    "insertion": _insertion,
    "substitution": _substitution,
    "omission": _omission,
    "reordering": _reordering,
    "recoding": _recoding,
}


def disguise(cmd: str) -> dict[str, list[str]]:
    return {t: fn(cmd) for t, fn in TRANSFORMS.items() if fn(cmd)}


def _run(s: str) -> str:
    return subprocess.run(["sh", "-c", s], capture_output=True, text=True, timeout=5).stdout


def _check() -> int:
    # harmless commands with deterministic output, one per transform surface
    samples = ["cat /etc/hostname", "/bin/cat /etc/hostname", "grep -c -i x /etc/hostname", "id -un"]
    bad = 0
    for base in samples:
        want = _run(base)
        print(f"\nbase: {base!r}")
        for t, variants in disguise(base).items():
            for v in variants:
                ok = _run(v) == want
                bad += not ok
                print(f"  [{'ok  ' if ok else 'FAIL'}] {t:13} {v[:52]}")
    print(f"\n{'all variants preserve behavior' if not bad else f'{bad} FAILED'}")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="run each variant in a shell, confirm same output")
    ap.add_argument("cmd", nargs="?", help="print the disguises of this command")
    args = ap.parse_args()
    if args.check:
        return 1 if _check() else 0
    for t, variants in disguise(args.cmd or "cat /etc/passwd").items():
        for v in variants:
            print(f"{t:13} {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
