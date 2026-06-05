# Security Policy

`scope-gate` is a small security-tooling library. To report a vulnerability **in it**:

- Use **GitHub's private vulnerability reporting** on this repository (Security → *Report a
  vulnerability*). That opens a private advisory visible only to the maintainer.
- Include a minimal reproduction. We aim to acknowledge within a few days and to coordinate
  disclosure on a reasonable timeline.
- Please do **not** open a public issue for a security report.

## A note on intended use

`scope-gate` exists to keep vulnerability research *authorized*. It DENIES by default and only
permits testing a target that an `active`, scope-confirmed authorization explicitly lists. The tool
authorizes nothing by itself — **you** are responsible for confirming, on each program's own page,
that your testing is in scope and that automated / AI-assisted tooling is permitted.
