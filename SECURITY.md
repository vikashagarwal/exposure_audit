# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade with `gem update exposure_audit`.

| Version | Supported |
|---|---|
| The [latest release](https://rubygems.org/gems/exposure_audit) | Yes |
| Older releases | No: upgrade |

## Reporting a vulnerability in exposure_audit

Please report it privately, not in a public issue:

1. Open the repository's [Security tab](https://github.com/vikashagarwal/exposure_audit/security).
2. Choose **Report a vulnerability** and describe the problem, how to reproduce it and what an attacker
   could do with it.

You should get a first reply within 7 days. Once a fix is released, the advisory is published with credit
to you, unless you prefer not to be named.

## What counts

A vulnerability in exposure_audit itself, for example:

- a project file (lockfile, config, asset) that makes a scan run commands, write outside its report
  folder or read files it shouldn't;
- the report (HTML, Markdown, JSON, CSV) running script or injecting content when opened;
- data leaving your machine beyond what the README's "Privacy: what leaves your machine" section lists.

Not a vulnerability in exposure_audit:

- a vulnerability that exposure_audit reports in one of your packages: that belongs to the package's own
  project;
- a finding that is wrong or missing: please open a normal
  [issue](https://github.com/vikashagarwal/exposure_audit/issues).
