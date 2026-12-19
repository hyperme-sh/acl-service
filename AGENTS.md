# ACL service

Standing engineering, deployment, tagging, and AI workflow rules live in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Product design, architecture, and the feature roadmap live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Do not restate those rules here.

## Local development

Read `README.md`. Preserve tenant/subject boundaries, fail-closed policy decisions, signature trust, replay and expiry checks.

Validate the package locally with:

```bash
bash scripts/check-package.sh
```

Do not run live policy, key, identity, or deployment operations during package checks.