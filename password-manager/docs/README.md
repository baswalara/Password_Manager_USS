# Aegis Vault – Documentation

| Folder / file | What is in it | Audience |
|---------------|---------------|----------|
| [user-guide.md](user-guide.md) | How to install and use every feature | End users, peer testers |
| [requirements.md](requirements.md) | Functional, measurable usability and non-functional requirements | Graders, team |
| [security/](security/) | Everything about security (below) | Graders, peer testers, team |
| [phase1/](phase1/README.md) | Usability study design, instruments, secondary research, design prototypes, evaluation report, poster 1 | Graders, team |
| [screenshots/](screenshots/) | Screenshots of the app (captured by the end-to-end suite) | Docs, posters |

## security/

| Document | Purpose |
|----------|---------|
| [security-requirements.md](security/security-requirements.md) | SR-001…SR-030 → threat → control → code → test |
| [threat-model.md](security/threat-model.md) | Assets, attackers in/out of scope, residual risk |
| [security-architecture.md](security/security-architecture.md) | Components, key hierarchy, webview isolation & bridge hardening, device unlock, rollback witness, supply chain |
| [data-flow.md](security/data-flow.md) | Step-by-step flows for every operation |
| [vault-format.md](security/vault-format.md) | Byte-level vault file specification |
| [ipc-api.md](security/ipc-api.md) | All 44 commands, events and the bridge protocol |
| [security-test-report.md](security/security-test-report.md) | Test inventory, results, audits |
| [bug-register.md](security/bug-register.md) | Every vulnerability found, root cause, fix, regression test |
| [known-limitations.md](security/known-limitations.md) | What is deliberately out of scope |
