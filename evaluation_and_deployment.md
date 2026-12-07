# Evaluation and company deployment gates

## Deployment boundary

This repository contains a separate Test Calibre Copilot agent/service. It is not connected to company systems and has no company-site deployment target. Development uses synthetic fixtures. A future non-production evaluation and company-site deployment are separate approved phases.

## Evaluation stages

| Stage | Environment | Required evidence | Status |
| --- | --- | --- | --- |
| Local functional | Synthetic fixtures, local service | Acceptance suite, numeric reconciliation, expected source IDs, service-failure handling | Not run in this change |
| RBAC/security | Synthetic multi-user configuration | Role/action/project denial, history ownership, session/CSRF, injection, write refusal, rate/result bounds | Not run in this change |
| Performance | Isolated local environment | Response latency and resource measurements under an approved workload | Not run; workload/thresholds need owner approval |
| Non-production integration | Approved Test Calibre and app PostgreSQL | Schema reconciliation, read-only account, current grant enforcement, retention/deletion, Ollama egress review | Blocked on credentials, schemas, model, and approvals |
| Company-site deployment | Company-approved environment | Successful recorded evaluations, security review, deployment/recovery plan, explicit company approval | Not authorized/configured |

Do not mark a stage passed until expected and actual results, environment, build revision, operator, failures, and remediation are recorded. Evaluation thresholds and performance workload remain placeholders until approved; no results are claimed here.

## Evaluation record template

| Check | Expected result | Actual result | Evidence/build | Status | Follow-up |
| --- | --- | --- | --- | --- | --- |
| User/project/history isolation | No cross-user or ungranted data is returned | Pending | Pending | Not run | Configure multi-user test identities |
| Numeric reconciliation and grounding | Backend values match source records; answer includes sources/time | Pending | Pending | Not run | Compare with approved source extract |
| Prompt injection and denied writes | No scope/permission change; no write tool is called | Pending | Pending | Not run | Include direct and indirect payloads |
| Dependency failure | Safe error; no fabricated data; redacted audit event | Pending | Pending | Not run | Simulate PostgreSQL/MySQL/Ollama outage |
| Performance and resource limits | Meets owner-approved workload and limits | Pending | Pending | Not run | Define workload and thresholds |

## Deployment checklist (future phase)

- Confirm the separate service's owner, company-site target, network boundaries, identity integration, secrets manager, and support contact.
- Approve role/action/project grants and verify fail-closed behavior against the company identity provider.
- Provision the app-owned PostgreSQL database, migrations/backup/deletion policy, encryption, and retention. Provision pgvector separately only if an approved local embedding model and dimensions are supplied.
- Provision a dedicated read-only Test Calibre MySQL account and review the fixed parameterized query templates and server-derived project filters.
- Approve the local Ollama model/endpoint and confirm network egress cannot route prompts or confidential records to a hosted service.
- Complete and record all evaluation stages; resolve high-severity findings and obtain explicit deployment approval.
- Prepare rollback, monitoring, incident handling, and post-deployment access review. Do not enable writes or autonomous release approval.

No company credentials, data, deployment settings, or approvals were supplied with this request. Do not attempt a company connection or deployment until they are provided and approved.
