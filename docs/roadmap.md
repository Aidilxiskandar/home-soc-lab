# Roadmap

Paced for about 4–5 hours a week. Each phase ends with something finished and shown in this repo.

## Phase 0: Plan and set up (done Nov 2026)
- [x] Create repo, roadmap and architecture plan
- [x] Record the first design decisions as ADRs
- [x] Give Docker Desktop enough memory for Wazuh (about 8 GB)

## Phase 1: Build the SIEM (done 5 Nov 2026)
- [x] Deploy Wazuh single-node with Docker Compose (4 Nov 2026)
- [x] Set up an Ubuntu Linux VM as the first victim endpoint (`soc-victim-01`, Ubuntu 24.04.5 ARM in UTM). Guide: [`docs/endpoints.md`](endpoints.md)
- [x] Enrol the agent on the Ubuntu VM (password-protected enrolment, group `linux-victims`)
- [ ] Enrol the macOS host agent (optional, deferred)
- [x] Confirm logs arrive: auth/sudo via journald (duplicates from auth.log removed), file integrity with who-data, CIS benchmark scan (5 Nov 2026)
- [x] Write the setup guide: [`docs/setup.md`](setup.md)
- **Deliverable:** working dashboard screenshot + setup guide anyone can follow ✅

## Phase 2: Attack and detect (done 10 Nov 2026)
Five simulations, each mapped to MITRE ATT&CK, detected live with 20 custom rules (13 fired live):
- [x] SSH brute force (T1110.001) — 100100 + 5551
- [x] New local account created (T1136.001) — 100114 (sudo), 100110 (UID 0)
- [x] Persistence via cron job (T1053.003) — 100120, 100121 (suspicious content)
- [x] Sensitive file changed, FIM (T1565.001) — 100131, 100133 (NOPASSWD sudoers)
- [x] Suspicious sudo / privilege escalation (T1548.003) — 100140/100141/100142
- **Deliverable:** detection coverage table filled in on the README ✅
- [x] Write up the `simulations/` folder (attacker steps + live results, 01-05)
- [x] Dashboard screenshots of 100133 (sudoers NOPASSWD) and 100114 (account escalation), embedded in the README

## Phase 3: Triage and report (done 10 Nov 2026)
Runs alongside TryHackMe SOC Level 1 / SAL1 study.
- [x] Write custom Wazuh rules and tune out noisy alerts (20 custom rules; lock-file FIM ignore; journald-only auth)
- [ ] Build a dashboard of key alerts (optional; the README embeds two key alert screenshots)
- [x] Write 3 SOC-style incident reports from lab alerts (IR-001 account escalation, IR-002 sudoers backdoor, IR-003 brute force)
- **Deliverable:** incident reports + tuning notes ✅

## Phase 4: Respond and apply (planned, optional, 2027)
- [ ] Automated response: Wazuh active response to block a brute-forcing source IP (scenario 01)
- [ ] Vulnerability detection on endpoints
- [ ] Write-up: "What a small business should monitor": a minimum SME monitoring plan and cost, for example for a cafe
- [ ] Tuning: extend rule 100120 to also catch cron-file deletions (today a deleted cron file only logs as built-in 553 at level 7; see [detection 03](../detections/03-cron-persistence.md))
- **Deliverable:** SME monitoring case-study write-up and LinkedIn post
