# Security Policy

RAMPART is a defensive research framework. It is not a production security
product and comes with no warranty or support commitment (see `LICENSE`).

## Supported versions

| Version | Status |
|---|---|
| 0.1.x | Current research release; fixes are made on `main` |

There are no long-term support branches. Documentation claims apply to the
version in this repository.

## Reporting a vulnerability

Please use **GitHub private vulnerability reporting / Security Advisories** on
the repository (`Security` tab → `Report a vulnerability`). Do not open a public
issue for a suspected vulnerability, and do not include secrets, private keys, or
personal data in a report.

Useful reports include:

- a bypass or fail-open path in component, boot-policy, update, baseline, or
  capability verification;
- an audit-log modification/drop that verification fails to detect under the
  documented assumptions;
- a sandbox escape from the isolation experiment to a path outside the granted
  mounts (within the documented bubblewrap boundary);
- path traversal, panic, or resource exhaustion from malformed input;
- a claim in the documentation that exceeds what the code does.

Out of scope: issues that require root/admin, compromised firmware or hardware,
physical access, a stolen signing key, or a compromised trust anchor. Those are
documented boundaries, not vulnerabilities. Dependency vulnerabilities should
also be reported upstream to the relevant crate.

## What to expect

This is a research project maintained on a best-effort basis. Reports will be
acknowledged when possible, investigated against the documented threat model,
and credited if the reporter wishes. Coordinated disclosure of 90 days is the
default before public discussion. No bounty is offered.

## Security claims

Claims are bounded by `docs/limitations.md` and the threat model. A valid
signature is not a statement that software is safe, and hash chaining is not
immunity against a privileged attacker. Please read those documents before
reporting a "missing" guarantee: if it is explicitly out of scope, the right
report is a documentation disagreement, which is still welcome.
