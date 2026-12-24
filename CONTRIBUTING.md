# Contributing

Thank you for helping banks and financial institutions defend their servers.
Contributions of all sizes are welcome: documentation, detection rules,
sanitised log-format examples, translations, and bug reports.

## Ground rules

1. **Defensive only.** Contributions must serve defence of systems the operator
   owns or is authorised to protect. Offensive tooling, evasion, or
   unauthorised-access content will be rejected. See [SECURITY.md](SECURITY.md).
2. **No real data, ever.** Never submit real bank logs, customer data,
   credentials, tokens, or addresses that identify a real victim or live
   attacker infrastructure. Use TEST-NET addresses only:
   `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737),
   and invented hostnames such as `demo-bank-core-01`.
3. **Honest claims.** Do not add claims of live server connection, automatic
   blocking on a real server, guaranteed protection, or certification.
   The dashboard imports logs; operators run block commands themselves.
4. **Be kind.** Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Bug reports** — use the Bug Report issue template. Include sanitised
  sample lines that reproduce the parsing/detection issue.
- **Feature requests** — use the Feature Request template. Explain the
  defensive operator problem it solves.
- **Detection rules** — use the Detection Rule template. Describe the log
  signal, threshold reasoning, expected severity, false-positive risks
  (including benign patterns), and TEST-NET examples of both attack and
  benign traffic.
- **Documentation & translations** — clarity for SOC operators worldwide is a
  feature. Keep commands copy-ready and add safety warnings where a step
  could lock an operator out.
- **Log formats** — propose parsers for additional formats with sanitised
  examples and field mappings.

## Pull request process

1. Fork the repository and create a branch, e.g. `docs/playbook-typo` or
   `detection/web-exploitation-paths`.
2. Make focused changes. Update related docs (`docs/detection-rules.md`,
   `sample-logs/README.md`, `CHANGELOG.md` under *Unreleased*) when behaviour changes.
3. If you change expected detections, state the new expected results and the
   benign-traffic behaviour explicitly — false positives matter.
4. Open a pull request using the PR template. Describe what changed, why,
   how you tested it, and confirm no real data or secrets are included.
5. Respond to review feedback. Maintainers may request changes to keep claims
   accurate and scope defensive.

## Style

- Clear, global English. Short sentences. Define acronyms on first use.
- Commands in fenced code blocks with a placeholder such as `<ATTACKER_IP>`
  unless the example uses a TEST-NET address.
- Brand: **ATTO SHOHOJ** in English text (spoken in Bangla as এত্ত সহজ).
  Do not redraw or recolor the logo in `assets/logo.png`.

## License

By contributing, you agree your contributions are licensed under the
**Apache License, Version 2.0** (see [LICENSE](LICENSE)).

## Questions

Open a discussion/issue for general questions, or contact ATTO SHOHOJ via
[www.attoshohoj.com](https://www.attoshohoj.com). For vulnerabilities, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.
