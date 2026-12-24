---
name: Detection rule proposal
about: Propose a new or tuned detection rule with attack and benign examples
title: "[Detection] "
labels: detection
assignees: ""
---

## Rule summary

- Proposed incident type:
- Proposed severity (critical / high / medium / low):
- Log source(s) (SSH auth.log / nginx / Apache / UFW / JSON / CSV):

## Log signal and threshold reasoning

<!-- Which fields, counts, time window, distinct accounts/ports/paths?
     Why this threshold? What volume do small vs large banks see? -->

## Attack example (TEST-NET only)

```text
Paste sanitised example lines using 192.0.2.0/24, 198.51.100.0/24,
or 203.0.113.0/24 only.
```

## Benign example that must NOT alert (or must alert only at low severity)

```text
Paste sanitised benign lines, e.g. typo-then-success, authorised scanner,
monitoring health checks, shared NAT/VPN egress.
```

## False-positive / false-negative risks

<!-- Shared IPs, NAT, scanners, broken clients, clock skew, log rotation.
     What should the operator verify before blocking? -->

## Recommended operator action

<!-- Contain / eradicate / recover steps for this incident type. -->

## Safety check

- [ ] Defensive only; no offensive or evasion content.
- [ ] No real bank logs, customer data, credentials, or victim details.
- [ ] Expected behaviour for both attack and benign examples is stated.
