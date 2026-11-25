# Home SOC Lab

[![validate](https://github.com/Aidilxiskandar/home-soc-lab/actions/workflows/validate.yml/badge.svg)](https://github.com/Aidilxiskandar/home-soc-lab/actions/workflows/validate.yml)

A self-built Security Operations Centre (SOC) lab running on a single laptop. I use it to practise the full blue-team loop: **collect logs → simulate attacks → detect → triage → report**.

> Status: ✅ Phases 1–3 complete: SIEM deployed, five scenarios detected live, and three SOC incident reports written. Phase 4 (active response, vulnerability detection) is planned. See the [roadmap](docs/roadmap.md).

**What this demonstrates.** I deployed and hardened a Wazuh 4.14.9 SIEM, onboarded an Ubuntu 24.04 endpoint, ran five attacks mapped to MITRE ATT&CK, and wrote 20 custom detection rules to fill the gaps the built-in rules left. Each scenario goes the whole way: **detect** (custom rules, file integrity monitoring with who-data showing who made each change), **investigate** (alert timelines, triage queries, endpoint cross-checks), and **report** (SOC-style incident reports with containment and lessons learned). Skills: SIEM deployment and hardening, detection engineering, MITRE ATT&CK mapping, FIM/who-data, and incident reporting.

## Why this project

I'm a cybersecurity graduate focusing on security operations and governance, risk and compliance (GRC). This lab is where I build and show hands-on skills: deploying a SIEM, writing detection rules, mapping attacks to MITRE ATT&CK, and writing incident reports the way a SOC analyst would.

It also asks a practical question: **what should a small business (like a cafe) actually monitor, and what would it cost?**

## Dashboard

![Wazuh dashboard showing the soc-victim-01 agent](assets/dashboard-soc-victim-01.png)

## Phase 1 highlights

- **Hardened the official Wazuh setup.** It ships with hard-coded default passwords, demo users with public passwords, and services on every network interface. Fixed all three and verified: defaults now return HTTP 401 ([ADR 0002](docs/adr/0002-run-wazuh-natively-in-docker.md)).
- **Closed a rogue-agent gap.** Agent enrolment was open to any device on the network. It now needs a password, and an attempt without one is rejected.
- **Found and fixed duplicate alerts.** Every login and sudo event arrived twice (from `/var/log/auth.log` and from journald), which would have inflated brute-force counts. Now each event is ingested from journald only, and verified as one alert per event.
- **File integrity with who-data.** Changes to `/etc`, sudoers and cron are attributed to the user who made them. `/etc/shadow` changes alert without sending password hashes to the SIEM.
- **CIS benchmark out of the box.** The first scan of the Ubuntu VM scored 46% on the CIS Ubuntu 24.04 benchmark, a baseline to harden later.

## Lab architecture

```
┌──────────────────────── MacBook (Apple Silicon, 16 GB) ─────────────────────────┐
│                                                                                 │
│   Docker Desktop                                 UTM virtual machine            │
│   ┌──────────────────────────────┐              ┌──────────────────────────┐    │
│   │ Wazuh 4.14.9 single-node     │  agent logs  │ soc-victim-01            │    │
│   │  • Wazuh manager             │◄─────────────│ Ubuntu 24.04 (ARM)       │    │
│   │  • Wazuh indexer             │              │  • Wazuh agent           │    │
│   │  • Wazuh dashboard           │              │  • SSH (lab password)    │    │
│   └──────────────────────────────┘              └──────────────────────────┘    │
│                                                              ▲                  │
│   Attacker: the Mac (SSH from 192.168.64.1) ─────────────────┤                  │
│   and attack commands run on the VM via sudo ────────────────┘                  │
│                                                                                 │
│   (macOS host agent: optional, deferred)                                        │
└─────────────────────────────────────────────────────────────────────────────────┘
```

Details and design decisions: [docs/architecture.md](docs/architecture.md) and [docs/adr/](docs/adr/).

## Repository map

| Folder | What's in it |
|---|---|
| [`configs/wazuh-rules/`](configs/wazuh-rules/) | `local_rules.xml`: the 20 custom rules (ids 100100–100199), one block per scenario |
| [`configs/wazuh/`](configs/wazuh/) | Hardened Docker Compose stack, setup script, manager config (no secrets) |
| [`configs/endpoint/`](configs/endpoint/) | Agent group config (FIM with who-data, journald) and lab SSH settings |
| [`simulations/`](simulations/) | Attacker steps and live results for each scenario |
| [`detections/`](detections/) | Rule logic, wazuh-logtest/sandbox tests, live evidence, false positives and tuning |
| [`incident-reports/`](incident-reports/) | Three SOC-style incident reports written from the live alerts |
| [`docs/`](docs/) | Roadmap, architecture, setup and endpoint guides, ADRs |
| [`assets/`](assets/) | Dashboard and alert screenshots used in this README |
| [`tools/`](tools/) | Rule validator (ids, levels, `if_sid` references, docs cross-check), link checker, and their tests |
| [`.github/`](.github/) | CI: validates the rules, checks doc links, ShellCheck, and a full-history gitleaks secret scan on every push |

## Skills demonstrated

- SIEM deployment, hardening and log onboarding (Wazuh)
- Detection engineering and rule tuning
- MITRE ATT&CK mapping
- File integrity monitoring with who-data
- Alert triage and incident reporting
- Documenting decisions and trade-offs

## Detection coverage

All five scenarios were **detected live** against the lab VM. Of the 20 active custom rules, **13 fired live**; the rest are tested (via `wazuh-logtest` and a sandbox) but need conditions that didn't arise in these runs, or were superseded by a higher-severity correlation rule.

| # | Scenario | MITRE ATT&CK | Custom rules (**bold** = fired live) | Custom rules fired live | Top level live (max defined) | Write-ups |
|---|---|---|---|---|---|---|
| 01 | SSH brute force | T1110.001 | **100100**, 100101, 100102 | 1 of 3 | 10 (13) | [sim](simulations/01-ssh-brute-force.md) · [detection](detections/01-ssh-brute-force.md) · [IR-003](incident-reports/IR-003-ssh-brute-force.md) |
| 02 | Local account creation | T1136.001, T1098 | **100110**, 100111–100113, **100114**, 100115 | 2 of 6 | 13 (14) | [sim](simulations/02-local-account-creation.md) · [detection](detections/02-local-account-creation.md) · [IR-001](incident-reports/IR-001-rogue-account-escalation.md) |
| 03 | Cron persistence | T1053.003 | **100120**, **100121**, **100122**, 100123 | 3 of 4 | 13 (13) | [sim](simulations/03-cron-persistence.md) · [detection](detections/03-cron-persistence.md) |
| 04 | Sensitive file tampering | T1565.001, T1548.003 | **100130**, **100131**, **100132**, **100133** | 4 of 4 | 14 (14) | [sim](simulations/04-sensitive-file-tampering.md) · [detection](detections/04-sensitive-file-tampering.md) · [IR-002](incident-reports/IR-002-sudoers-nopasswd-backdoor.md) |
| 05 | Sudo abuse | T1548.003 | **100140**, **100141**, **100142** | 3 of 3 | 12 (12) | [sim](simulations/05-sudo-abuse.md) · [detection](detections/05-sudo-abuse.md) |

Built-in rules that also fired live and corroborated: 5760/5503/5551 (01), 5901/5902 (02), 2833 (03). Rule 100130 first fired live on the account files during the scenario 02 run. A 21st rule (100143, sudo by a non-admin) is written but commented out until a CDB list of admin names exists on the manager.

Attacker steps for each scenario are in [`simulations/`](simulations/); the matching detection logic and tuning are in [`detections/`](detections/).

### Example alerts

A level-14 alert on a sudoers backdoor — the alert's diff captured the exact planted line (`labuser ALL=(ALL) NOPASSWD: ALL`):

![Wazuh alert 100133 — sudoers NOPASSWD backdoor, level 14](assets/alert-100133-sudoers-nopasswd.png)

A level-13 correlation alert — a brand-new account added to the `sudo` group within 10 minutes of being created:

![Wazuh alert 100114 — new account added to a privileged group, level 13](assets/alert-100114-account-escalation.png)

Running the attacks for real surfaced things a paper exercise would miss: a built-in burst rule (5763) that didn't fire because it shared a counter with a custom rule; a custom rule (100122) that was dead on Ubuntu 24.04 until rewritten (now confirmed firing live); and a ~21-minute endpoint clock skew that split event timelines between the raw log and the alert.

## Disclaimer

All attacks in this lab run only against machines I own, inside an isolated lab. Nothing here is aimed at third-party systems. This repo contains no data from any employer or client.

## License

[MIT](LICENSE)
