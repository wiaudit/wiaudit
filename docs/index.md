---
title: wiaudit — GitHub Actions → Azure OIDC troubleshooting and audit
description: Fix AADSTS700213 and find risky federated identity credentials in Microsoft Entra ID. Free, open source, read-only.
---

# wiaudit

**wiaudit** is a free, open-source, read-only CLI that:

- explains why a GitHub Actions job using `azure/login` with OIDC fails with
  **`AADSTS700213: No matching federated identity record found`** (`wiaudit doctor`), and
- audits every federated identity credential in a Microsoft Entra ID tenant for risky trust (`wiaudit scan`).

```bash
pip install wiaudit
az login
wiaudit collect azure -o azure-snapshot.json --all-subscriptions
wiaudit doctor --azure azure-snapshot.json      # run inside the repository
```

## Need an expert review?

[Fixed-price GitHub Actions → Azure trust audit](audit.md): report, remediation plan with ready-to-run commands, walkthrough with your team.

## Guides

- [AADSTS700213 in GitHub Actions: every cause and the exact fix](aadsts700213.md)
- [GitHub immutable OIDC subject (July 2026): why azure/login stopped working for new or renamed repos](immutable-subject.md)
- [How to audit federated identity credentials in Entra ID](audit-federated-credentials.md)

Source code and issues: [github.com/wiaudit/wiaudit](https://github.com/wiaudit/wiaudit) ·
Package: [pypi.org/project/wiaudit](https://pypi.org/project/wiaudit/)
