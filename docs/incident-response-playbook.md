# Incident Response Playbook

Step-by-step containment, eradication, and recovery for incidents raised by
the Bank Server Defense Dashboard. The dashboard generates a per-incident
playbook (11 tasks in the 2026-12-25 containment test); this document explains
the reasoning and safety checks behind those tasks.

> **Critical honesty note:** Adding an IP to the dashboard blocklist and
> marking an incident *contained* records your decision — it does **not**
> block anything on a real server. Enforcement happens only when an
> authorised operator runs the generated command on the server or firewall.
> The dashboard has no live connection to your server and performs no
> automatic blocking.

## Before you act (60-second safety check)

- [ ] Confirm the incident: attacker IP, attack type, targeted account,
      attempt count, any success?
- [ ] Check the IP is not your office, VPN, NAT egress, monitoring system,
      or authorised scanner. Blocking a shared address can cause an outage.
- [ ] Confirm you have a **second admin path** (console/bastion/break-glass)
      before locking accounts or tightening firewall rules.
- [ ] Note the time, your name, and the incident reference for the report.
- [ ] If compromise is possible, preserve logs/evidence before cleanup,
      per your institution's policy and any regulator notification duties.

## Contain

Goal: stop the attacker reaching the server and stop any live session.

1. **Block the attacker IP** using the command for your platform.
   Replace `<ATTACKER_IP>` with the incident IP. Examples use TEST-NET
   addresses in the sample logs; use the real incident IP only on your systems.

   UFW:
   ```bash
   sudo ufw deny from <ATTACKER_IP> to any
   sudo ufw status numbered
   ```

   iptables:
   ```bash
   sudo iptables -I INPUT -s <ATTACKER_IP> -j DROP
   sudo iptables -L INPUT -n --line-numbers
   ```

   fail2ban:
   ```bash
   sudo fail2ban-client set sshd banip <ATTACKER_IP>
   sudo fail2ban-client status sshd
   ```

   Windows Firewall (PowerShell, elevated):
   ```powershell
   New-NetFirewallRule -DisplayName "Block <ATTACKER_IP>" -Direction Inbound -RemoteAddress <ATTACKER_IP> -Action Block
   ```

   nginx (inside the relevant `server`/`location` block, then reload):
   ```nginx
   deny <ATTACKER_IP>;
   ```
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

2. **Kill active sessions** for a possibly compromised account.
   Linux example (verify the user/session first):
   ```bash
   who
   sudo pkill -KILL -u <ACCOUNT>
   ```
   Web applications: invalidate the account's sessions/tokens server-side.

3. **Lock the targeted account** pending investigation where compromise is
   possible. Linux example:
   ```bash
   sudo usermod -L <ACCOUNT>
   ```
   Re-enable only after credential rotation and owner verification.
   Never lock your only admin account without a tested break-glass path.

4. **Record containment** in the dashboard: blocklist entry with reason,
   incident status contained, commands run, operator, timestamp.
   Export the blocklist for the firewall/network team.

## Eradicate

Goal: remove the attacker's foothold and the weakness they used.

- [ ] **Rotate credentials:** force password change, replace SSH keys,
      revoke API tokens/sessions for the targeted account. Check whether the
      same password was reused elsewhere.
- [ ] Review account changes: new users, sudoers/group changes, new SSH
      `authorized_keys`, cron jobs, systemd services, web shells, modified files.
- [ ] Review what a successful session accessed (shell history where
      available, application audit logs, database logs) — scope data exposure.
- [ ] Patch the exploited/probed service. Verify `/.env`, `/.git/`,
      backups, and admin panels are not publicly exposed.
- [ ] Harden the entry point: key-only SSH, disable root password login,
      MFA, source-IP restrictions/VPN for management ports, login rate limits,
      fail2ban or equivalent, WAF rules for web login endpoints.
- [ ] Search other servers' logs for the same IP/account pattern. Import
      those logs and correlate before declaring eradication complete.

## Recover

Goal: return to normal operations with monitoring for recurrence.

- [ ] Re-enable locked accounts only with new credentials and owner verification.
- [ ] Decide block duration: temporary vs permanent, with a review date.
      Document how to unblock (e.g. `sudo ufw delete deny from <ATTACKER_IP> to any`)
      so a mistaken block can be reversed quickly.
- [ ] Import fresh logs after containment and confirm attack traffic stopped
      (or is now blocked at the firewall). Watch for new IPs with the same pattern.
- [ ] Restore from known-good backups if integrity is in doubt; do not trust
      a compromised host's own binaries or logs alone.
- [ ] Complete the downloadable incident report: timeline, impact, actions,
      evidence preserved, notifications made, lessons learned.
- [ ] Brief management and, where required, your regulator/CERT within your
      institution's mandated timelines. This playbook does not replace legal
      or regulatory advice.

## By incident type — first move

| Incident | First move |
|---|---|
| Possible Account Compromise (critical) | Block IP + kill sessions + lock/rotate account, then investigate |
| Brute Force SSH (high/critical) | Block IP, confirm key-only SSH / no root password login |
| Brute Force web login (critical) | Block/rate-limit IP at nginx/WAF, check for any success, MFA review |
| Web Exploitation (critical) | Block IP, verify probed files are not exposed, patch |
| Port Scan (medium) | Block/monitor IP, verify only intended ports are open |
| Suspicious Login, low (may be benign) | Verify with the user first; do not auto-block a likely typo |

## What not to do

- Do not “hack back”, scan, or access the attacker's systems. Defence and
  reporting only; unauthorised access is illegal in most jurisdictions.
- Do not delete logs to “clean up” before evidence is preserved.
- Do not announce demo/sample data as a real incident.
- Do not claim the dashboard blocked the attacker automatically — record
  honestly that your team enforced the block.
