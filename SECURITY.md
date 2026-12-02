# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately, through GitHub's private vulnerability
reporting on this repository (Security → Report a vulnerability) or by contacting the
maintainer, [@Ashin-06](https://github.com/Ashin-06), directly. Do not open a public issue.

Include what you found, how to reproduce it and what an attacker could do with it. You should
get an acknowledgement within 5 working days. Please give us 90 days to fix an issue before
disclosing it, and don't test against anyone else's deployment.

## Supported versions

| Version | Supported |
|---|---|
| 2.0.x | yes |
| < 2.0 | no |

## Scope

In scope: the gateway and its forwarding path, the detection layers and their thresholds, the
policy engine, the audit log, the dashboard and its API, the adapters, the container image, the
Kubernetes manifests and the CI configuration. A way to get a tool call past the gateway without
it being evaluated, to make a blocked call run, or to alter the audit log unnoticed is the most
serious class of report.

Out of scope: attacks the detectors are known to miss (see `THREAT_MODEL.md` and the evaluation
results in `evals/`), and findings that need an already-compromised host or a leaked dashboard
credential.

Known limitation: the dashboard keeps its session token in `localStorage`, so an XSS bug in the
dashboard would expose it.

This project has **not** had an independent security review or penetration test.
