# scope-gate

**A deny-by-default authorization gate for responsible vulnerability research.**

Vulnerability research is legitimate *because* it is authorized. `scope-gate` is the small piece of
infrastructure that enforces it: for any target it answers *"are we allowed to test this, under which
program, by what rules?"* — and the answer is **DENY** unless an `active`, scope-confirmed
authorization explicitly says otherwise. Put it in front of any tool, script, or agent so nothing
touches a target you have not confirmed is in scope.

## Use it

```sh
pip install "git+https://github.com/StellarRequiem/scope-gate"
cp authorizations.template.yaml authorizations.yaml    # then add a real, scope-confirmed entry
scope-gate github.com/acme/widget                      # exit 0 = ALLOW · 1 = DENY
```
```python
from scope_gate import check

v = check("github.com/acme/widget")
if not v.allowed:
    raise SystemExit(f"refusing to test {v.target}: {v.reason}")
# v.rules carries the program's rules (poc_required, automated_tooling, disclosure timeline)
```
DENY by default: an empty registry, a `paused`/`example` entry, an out-of-scope match, or an unknown
target all return `allowed = False`. Only an `active` entry whose `in_scope` matches (and whose
`out_of_scope` does not) authorizes anything.

## The practice this enforces — a responsible-research charter

`scope-gate` is one guardrail in a deliberately disciplined practice. The principles:

- **Authorized-only.** Nothing is tested until it is confirmed in-scope of a current,
  legitimately-authorized program, on the program's own page. This gate makes that a mechanical
  precondition, not a good intention.
- **Coordinated disclosure.** Findings go to the maintainer through the program's coordinated
  process and respect its embargo. No public 0-day, no extortion, no disclosure outside the channel.
- **Proof, not slop.** Every reported finding is backed by a minimal, runnable proof-of-concept the
  maintainer can reproduce. A report we cannot reproduce ourselves, we do not file — unverified or
  AI-generated claims are not submitted.
- **Calibrated and honest.** Findings are de-duplicated against prior disclosures before submission;
  uncertainty is stated, not hidden; and the honest *"no finding here"* is treated as a valid,
  valuable result rather than a failure to manufacture one.
- **AI-assisted, human-gated.** AI is used for code analysis and PoC validation. A human authorizes
  scope and makes the disclosure decision. There is no autonomous exploitation and no autonomous
  submission.

This repository is public on purpose: the *guardrails and methodology* are open; the *operations*
(specific targets, findings, and PoCs prior to coordinated disclosure) are kept private — exactly as
responsible disclosure requires.

## Track record — verifiable, trustworthy tooling

The same discipline runs through the published work it sits alongside:

- **[verity-core](https://github.com/StellarRequiem/verity-core)** — a verification primitive + MCP
  gate + CI check: refuse to believe a result-claim until it clears empirical and statistical-rigor
  hygiene.
- **[firewall](https://github.com/StellarRequiem/firewall)** — a GitHub Action that verifies an AI's
  claims against ground truth before you trust them.
- **[grounded](https://github.com/StellarRequiem/grounded)** — a research agent that checks whether
  claims are actually grounded in their sources.

A researcher who builds tools to *refuse unverified claims* is a researcher who can be trusted not to
file them.

## Tests

```sh
pip install -e . pytest pyyaml && pytest -q
```

## License

Apache-2.0. Built by **Alex Price** ([@StellarRequiem](https://github.com/StellarRequiem) ·
[𝕏](https://x.com/StellarRequiem)).
