"""`python -m scope_gate <target>` (or the `scope-gate` console script).

Exit code IS the verdict, so it can gate a script or CI step:  0 = ALLOW · 1 = DENY.
"""
import sys

from .authz import check


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: scope-gate <target>", file=sys.stderr)
        return 2
    v = check(argv[0])
    print(f"[{'ALLOW' if v.allowed else 'DENY '}] {v.target}")
    if v.allowed:
        print(f"  program: {v.program} ({v.platform})   matched: {v.matched}")
        if v.rules:
            print(f"  rules:   {v.rules}")
        print("  → testing permitted; operate within the rules above, build a PoC, "
              "disclose only verified findings.")
    else:
        print(f"  reason:  {v.reason}")
        print("  → DO NOT test. Add an active, scope-confirmed authorization first "
              "(authorizations.yaml).")
    return 0 if v.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
