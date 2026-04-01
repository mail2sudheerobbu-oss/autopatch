# AutoPatch 🛡️
**Agentic CVE & Dependency Remediation Platform**

AutoPatch is a fully autonomous security agent that continuously monitors your repositories for CVE vulnerabilities and outdated dependencies, automatically applies safe fixes, and opens pull requests on shadow branches — all without touching production.

## Quick Start — Demo Mode (No credentials needed)

```bash
git clone https://github.com/sudheerobbu/autopatch.git
cd autopatch
make demo
```

Then visit:
- **API + Docs**: http://localhost:8000/docs → `POST /demo/scan`
- **Queue Monitor**: http://localhost:5555
- **Demo Dashboard**: http://localhost:3000

## Production Setup

### 1. Create a GitHub App
Go to https://github.com/settings/apps → New GitHub App
- **Webhook URL**: `https://your-domain.com/webhooks/github`
- **Permissions**: Read code, Read/write pull requests, Read metadata
- **Events**: Push, Pull request, Installation

### 2. Configure environment
```bash
cp .env.example .env
# Fill in GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY, GITHUB_WEBHOOK_SECRET
# Add ANTHROPIC_API_KEY for AI-powered code fixes
# Add NVD_API_KEY and SNYK_API_TOKEN for CVE intelligence
```

### 3. Start the platform
```bash
make dev
```

### 4. Install the GitHub App on your org
Install your GitHub App on the organization/repos you want to monitor.
AutoPatch will immediately start scanning on the next push.

## How It Works

1. **Webhook received** — GitHub/Bitbucket sends a push event to AutoPatch
2. **Repo cloned** — AutoPatch clones at the exact commit SHA
3. **Ecosystems detected** — npm, pip, Maven, Go, Rust, .NET, Ruby, PHP
4. **CVEs queried** — NVD + OSV + Snyk + custom feeds in parallel
5. **Fixes resolved** — Safe upgrade versions found without breaking deps
6. **Shadow branch created** — `autopatch/fix-YYYYMMDD-<job-id>`
7. **Fixes applied** — Manifest files updated, AI patches for complex CVEs
8. **PR opened** — Full before/after report embedded in PR description

## Repository-Level Policy (`.autopatch.yml`)

```yaml
autopatch:
  enabled: true
  severity_threshold:
    auto_fix: HIGH          # AUTO-FIX: CRITICAL + HIGH
    report_only: MEDIUM     # REPORT ONLY: MEDIUM + LOW
  excluded_packages:
    - "legacy-internal-lib"
  pinned_versions:
    spring-boot: "2.7.x"   # Don't auto-upgrade beyond this
  branch:
    prefix: "security/autopatch"
  pr:
    assignees: ["@security-team"]
    labels: ["security", "autopatch"]
```

## Architecture

See [AutoPatch_Solution_Architecture.html](./AutoPatch_Solution_Architecture.html) for the full interactive architecture diagram.

**Key components:**
- **SCM Gateway** — GitHub App + Bitbucket OAuth webhook handlers
- **Scanner Agents** — Per-ecosystem dependency extraction (npm/pip/maven/go/cargo/.NET)
- **CVE Aggregator** — Parallel NVD + OSV + Snyk + custom feed queries with Redis caching
- **Fix Engine** — Version resolver + AI code-level patching (Claude)
- **Policy Engine** — Per-org/per-repo configurable rules
- **Git Operations** — Shadow branch creation + PR automation

## Supported Ecosystems

| Ecosystem | Manifest Files |
|-----------|---------------|
| JavaScript/TypeScript | package.json, yarn.lock, pnpm-lock.yaml |
| Python | requirements.txt, pyproject.toml, Pipfile |
| Java/Kotlin | pom.xml, build.gradle, build.gradle.kts |
| Go | go.mod, go.sum |
| Rust | Cargo.toml, Cargo.lock |
| .NET | *.csproj, packages.config |
| Ruby | Gemfile, Gemfile.lock |
| PHP | composer.json, composer.lock |

## GitHub Codespaces (One-Click Demo)

Click the button below to launch a fully configured demo environment in GitHub Codespaces:

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/sudheerobbu/autopatch?quickstart=1)

The Codespace will automatically:
1. Start all services (API, worker, PostgreSQL, Redis)
2. Open the API docs in your browser
3. Be ready to demo in ~2 minutes

## License

MIT © Sudheer Obbu
