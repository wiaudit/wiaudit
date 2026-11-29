---
title: "GitHub Actions → Azure trust audit (fixed price)"
description: "A one-off, read-only audit of every federated identity credential and CI workflow that can get tokens in your Azure tenant, with a remediation plan."
---

# GitHub Actions → Azure trust audit

**A fixed-price, read-only review of everything in your Microsoft Entra ID tenant that a CI workflow can
log in as — with a prioritized remediation plan your team can apply the same week.**

Workload identity federation removed secrets from CI, but it created a new kind of standing trust that
nobody reviews: *whoever can run a matching workflow can act as that identity in Azure*. In a first run
on a large production tenant, about **15% of all GitHub trust pointed to personal GitHub accounts**,
outside the company's SSO and offboarding.

## What you get

| Deliverable | Details |
| --- | --- |
| **Audit report** | Every federated credential, the GitHub owner/repo it trusts, roles it holds and the risk, as HTML and PDF ([sample report](sample-report.html), fictional data) |
| **Remediation plan** | Prioritized fixes with ready-to-run `az` commands (or Terraform), e.g. moving trust out of personal accounts, binding `repository_id`, migrating to immutable subjects |
| **Workflow review** | `pull_request_target`, `id-token` permissions, long-lived `creds:` secrets, jobs that will fail with AADSTS700213 |
| **60-minute walkthrough** | Call with your platform / security team to go through findings and agree on owners |
| **Evidence for auditors** | Summary you can attach to NIS2 / ISO 27001 access-review evidence |

## How it works

1. **Scoping call (free, 20 min):** subscriptions, GitHub organizations, timeline.
2. **Collection — in your environment, read-only:** your engineer runs
   `wiaudit collect azure` with Reader access and sends the snapshot file, or grants temporary Reader
   access. No write permissions, no credentials leave your side, nothing is installed in your tenant.
3. **Analysis and report:** within 3 working days.
4. **Walkthrough and remediation support:** questions answered for 2 weeks after delivery.

Data is used only for the audit and deleted after delivery. NDA on request.

## Price

**Fixed price from €900 (excl. VAT) per Entra ID tenant**, up to 10 subscriptions.
Larger estates and recurring quarterly reviews: quoted after the scoping call.

## Contact

Email **hello@wiaudit.dev** with your company name and the approximate number of subscriptions and
GitHub organizations.

The audit is run by the author of [wiaudit](https://github.com/wiaudit/wiaudit), the open-source tool
behind it. You can always run the tool yourself for free — the audit adds expert review, prioritization
and a remediation plan.
