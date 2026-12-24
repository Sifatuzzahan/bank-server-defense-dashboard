# GitHub Publish Checklist (for Sifatuz)

Step-by-step for **Sifatuzzahan (Sifatuz)** to publish this repository when
ready. Nothing has been published yet, and the v1.0.0 notes in
[`../CHANGELOG.md`](../CHANGELOG.md) stay **draft/unreleased** until you
complete this checklist and tag the release.

> **Never paste a GitHub token, password, or private key in chat** — not to
> Muse, not to anyone. Sign in on GitHub's own website/app, or use GitHub's
> official credential flow on your own computer. If a token was ever shared,
> revoke it in GitHub Settings → Developer settings and create a new one
> privately.

## 1. Decide: public or private?

| Option | Choose it if… |
|---|---|
| **Public** | You want global visibility, community contributions, and a public portfolio signal. Anyone can read/fork under Apache-2.0. |
| **Private** | You want to share only with invited banks/reviewers first. You can make it public later. |

Recommendation: start **private** if any bank pilot conversation needs
confidentiality; go **public** when you are ready for worldwide discovery.
Either way, first complete the safety sweep in step 3.

## 2. Repository name, description, topics

Name options (pick one; `bank-server-defense-dashboard` is recommended):

- `bank-server-defense-dashboard` ✅ recommended — clear, searchable
- `bank-server-defense` — shorter
- `atto-shohoj-bank-defense-dashboard` — brand-first

Description (paste into GitHub's *Description* field):

```text
Defensive SOC console for banks worldwide: import SSH/nginx/UFW logs, identify attacker IPs and attack types, contain incidents, generate block commands and reports. Defensive only; no live server connection.
```

Website field:

```text
https://www.attoshohoj.com
```

Topics/tags (GitHub → About → Topics):

```text
cybersecurity, banking-security, soc, incident-response, log-analysis,
brute-force-detection, ssh-security, nginx, ufw, fail2ban, defensive-security,
threat-detection, bangladesh, fintech-security
```

## 3. Safety sweep before publishing

- [ ] Search the repo for real data: real bank names/logs, customer data,
      credentials, tokens, private IPs of real institutions. Sample logs must
      contain only TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`,
      `203.0.113.0/24`).
- [ ] Confirm `.gitignore` is present and no `.env`, key, or real `*.log`
      file (outside `sample-logs/`) is included.
- [ ] Confirm honest-limit wording is intact: no live connection, no
      automatic blocking, no guaranteed protection, no certification claim.
- [ ] Confirm license is **Apache-2.0** everywhere (README badge/text,
      LICENSE, CONTRIBUTING) with copyright Sifatuzzahan / ATTO SHOHOJ 2026.
- [ ] Confirm `assets/logo.png` is the official ATTO SHOHOJ logo, unmodified.
- [ ] Read README once as a stranger: title, value prop, quick start,
      test evidence with benign caveat, limitations, author.

## 4. Create the repository on GitHub (website)

1. Sign in at [github.com](https://github.com) with your own account.
2. Click **+** (top right) → **New repository**.
3. Owner: your account (or your ATTO SHOHOJ organisation, if you create one).
   Repository name: `bank-server-defense-dashboard`.
4. Paste the description above. Choose **Public** or **Private** (step 1).
5. Do **not** tick “Add a README”, “.gitignore”, or “license” — this folder
   already contains them. An empty repo makes the first push clean.
6. Click **Create repository**. Keep the page open; it shows push commands
   with your exact username — use those, not examples with someone else's name.

## 5. Push this folder (your computer)

Open a terminal in this folder
(`bank-server-defense-dashboard/`) and run:

```bash
git init
git add .
git status
```

Check `git status` carefully: only intended files, no secrets, no real logs.
Then:

```bash
git commit -m "Initial release: Bank Server Defense Dashboard docs, sample logs, playbooks"
git branch -M main
git remote add origin https://github.com/<YOUR-GITHUB-USERNAME>/bank-server-defense-dashboard.git
git push -u origin main
```

Replace `<YOUR-GITHUB-USERNAME>` with your username from step 4.
If Git asks you to sign in, use GitHub's browser/credential-manager flow on
your computer. **Do not paste a token into chat or into a file in the repo.**

## 6. Configure the repository page

- [ ] **About** (gear icon): set description, website
      `https://www.attoshohoj.com`, and topics from step 2.
- [ ] Confirm README renders: logo, badges, mermaid diagram, tables.
- [ ] **Settings → General → Features:** enable Issues. Enable Discussions
      only if you will moderate them.
- [ ] **Settings → Security:** enable private vulnerability reporting if
      available, so SECURITY.md reporting works as described.
- [ ] Pin the repository on your GitHub profile if public.

## 7. Create the v1.0.0 release

1. First update `CHANGELOG.md`: move v1.0.0 from draft wording to the actual
   release date, and remove “draft/unreleased” labels. Update the README
   status badge.
2. Commit and push that change.
3. On GitHub: **Releases → Draft a new release**.
4. Tag: `v1.0.0` (create new tag on publish). Title:
   `v1.0.0 — Bank Server Defense Dashboard`.
5. Paste the v1.0.0 notes from `CHANGELOG.md`, keeping the honest
   limitations and benign-traffic caveat.
6. Click **Publish release**. Only now is v1.0.0 released.

## 8. After publishing

- [ ] Share the repo link with pilot banks / on your channels, with honest
      wording: import-based triage, operator-enforced blocks, defensive only.
- [ ] Watch Issues; use the templates to triage bugs, features, detection rules.
- [ ] Never accept real bank logs or secrets in issues — ask reporters to
      sanitise to TEST-NET examples or contact you privately per SECURITY.md.
- [ ] Record feedback for the 2026–2027 roadmap; keep pricing/pilot terms in
      direct agreements, not as promises in the repo.
