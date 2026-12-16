# BackendSentinel

**AI application security investigator for backend applications** — built to understand architecture, authorization flows, and business logic, not only match static patterns.

BackendSentinel indexes how your API is actually wired (routes, middleware, data access, dependencies), runs deterministic checks for high-impact vulnerability classes, and optionally deepens the review with an AI investigator that proposes context-aware remediations.

## Problem

Traditional SAST often misses issues that matter in production:

- Broken authorization and IDOR across handlers
- Insecure or missing authentication on sensitive routes
- SQL / NoSQL injection in real query builders
- JWT implementation mistakes (`none` algorithm, disabled verification)
- Weak tenant isolation in multi-tenant SaaS
- Hard-coded secrets and tokens
- Webhook endpoints without signature verification

## Differentiator

| Typical scanner | BackendSentinel |
|-----------------|-----------------|
| Pattern rules on isolated files | **Architecture map** (routes ↔ middleware ↔ data layer) |
| Generic CWE hits | **Authorization-flow** and business-logic oriented findings |
| PDF of problems | **Remediation hints**, SARIF, and optional **AI investigation** with patch sketches |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Scan the included vulnerable Express demo
backendsentinel scan examples/vulnerable-express

# JSON / SARIF for CI
backendsentinel scan examples/vulnerable-express --format sarif -o results.sarif

# Architecture-only view
backendsentinel architecture ./your-api-repo

# AI investigation (set OPENAI_API_KEY)
export OPENAI_API_KEY=...
backendsentinel scan ./your-api-repo --investigate
```

## What it analyzes

1. **Repository discovery** — languages, frameworks, dependency manifests  
2. **Structural extraction** — Express/FastAPI routes, middleware references, dynamic query sites  
3. **Deterministic investigators** — auth surface, injection, JWT, secrets, tenant scoping, webhooks  
4. **Optional LLM pass** — exploitation narratives and prioritized fixes using bundled code context  

## Product direction

**Who pays:** software companies, development agencies, and security-conscious SaaS teams that need understandable, actionable backend AppSec without drowning in false positives.

**Roadmap (high level):**

- Deeper framework adapters (NestJS, Django, Gin, Spring)
- PR-scoped scans and merge-ready patches
- Hosted scans in isolated workers (no production credentials, path-safe checkout)
- Custom authorization models (`repository context` / threat model YAML)
- Reachability-aware dependency risk (exploitability, not just CVE presence)

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).