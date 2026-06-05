"""The authorization gate — DENY by default.

Vulnerability research is legitimate *because* it is authorized. Nothing should be tested until
the target is confirmed in-scope of a current, legitimately-authorized program. This gate is that
confirmation: for a given target it answers "are we allowed to test this, under which program, by
what rules?" — and the answer is **DENY** unless an `active` authorization explicitly says so.

It reads a single `authorizations.yaml` registry (see `authorizations.template.yaml`). The path
defaults to `./authorizations.yaml`, overridable with the `SCOPE_GATE_REGISTRY` env var.
"""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - yaml is a declared dependency
    yaml = None

DEFAULT_REGISTRY = Path(os.environ.get("SCOPE_GATE_REGISTRY", "authorizations.yaml"))


@dataclass
class Verdict:
    """The gate's answer for one target. `allowed` is the only thing that gates an action;
    everything else explains *why* and, on ALLOW, *under which program + rules*."""
    allowed: bool
    target: str
    program: str | None = None
    platform: str | None = None
    matched: str | None = None
    rules: dict = field(default_factory=dict)
    reason: str = ""


def load_authorizations(path=DEFAULT_REGISTRY) -> list[dict]:
    """Load the authorization entries from the YAML registry (empty list if missing/unparseable)."""
    p = Path(path)
    if yaml is None or not p.exists():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return [a for a in (data.get("authorizations") or []) if isinstance(a, dict)]


def _norm(s) -> str:
    return str(s or "").strip().lower()


def _match(target: str, patterns) -> str | None:
    """First pattern that matches the target — a glob (``*``/``?``) by fnmatch, else a substring."""
    t = _norm(target)
    for pat in (patterns or []):
        p = _norm(pat)
        if not p:
            continue
        if "*" in p or "?" in p:
            if fnmatch.fnmatch(t, p):
                return str(pat)
        elif p in t:
            return str(pat)
    return None


def check(target: str, authorizations=None) -> Verdict:
    """DENY by default. ALLOW only if an ACTIVE authorization lists the target in-scope and does
    NOT also list it out-of-scope. Pass `authorizations` explicitly (a list of entry dicts) or let
    it load the registry. A `paused` / `example` / absent status authorizes nothing."""
    target = (target or "").strip()
    if not target:
        return Verdict(False, target, reason="empty target")
    auths = authorizations if authorizations is not None else load_authorizations()
    if not auths:
        return Verdict(False, target, reason="no authorizations on file — DENY by default")

    excluded_note = None
    for a in auths:
        if _norm(a.get("status")) != "active":
            continue                                  # only `active` entries can authorize
        hit = _match(target, a.get("in_scope"))
        if not hit:
            continue
        oos = _match(target, a.get("out_of_scope"))
        if oos:
            excluded_note = f"matched '{a.get('program')}' but is OUT of scope ({oos})"
            continue                                  # in-scope hit, but explicitly excluded
        return Verdict(
            True, target, program=a.get("program"), platform=a.get("platform"),
            matched=hit, rules=a.get("rules", {}) or {},
            reason=f"in-scope of '{a.get('program')}' (matched {hit})",
        )
    return Verdict(False, target,
                   reason=excluded_note or "no active authorization covers this target — DENY by default")
