# CloudGuard — Cloud, .env, Container & GitHub Repo Security Analyzer

[![CI](https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer/actions/workflows/ci.yml)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-339933?logo=node.js&logoColor=white)
![Coverage](https://img.shields.io/badge/Coverage-%3E95%25-10b981?logo=jest&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-3.0.3-6ba539?logo=openapiinitiative&logoColor=white)
![Zod](https://img.shields.io/badge/Validation-Zod-3068b7)
![Docker](https://img.shields.io/badge/Docker-Hardened%20Alpine-2496ed?logo=docker&logoColor=white)

**Live Demo:** [https://cloudguard-security-scanner.onrender.com](https://cloudguard-security-scanner.onrender.com)

![CloudGuard Showcase Banner](./assets/cloudguard-banner.jpg)

A production-grade, zero-cost **DevSecOps Security Analyzer & Web Dashboard** built with **Node.js, Express, Helmet, Zod, OpenAPI 3.0.3 (Swagger UI), and Jest**. Audit **`.env` files, `Dockerfile`, `docker-compose.yml`, Kubernetes YAML, Terraform, Cloud JSON infrastructure configs, and public GitHub repositories** for leaked credentials and security misconfigurations in seconds — 100% in memory.

---

## System Architecture

```mermaid
flowchart LR
  Client["Web Dashboard / CLI / REST Client"] --> Express["Express + Helmet CSP + Rate Limiter"]
  Express --> Docs["OpenAPI 3.0.3 Spec & Swagger UI (/api-docs)"]
  Express --> Zod["Strict Zod Schema Validation Middleware"]

  Zod --> Router["Multi-Engine Scan Orchestrator"]

  Router --> Secrets["Secret Scanner (11 Credential Families + Safe Masking)"]
  Router --> DockerScan["Dockerfile & Compose Auditor (Root, Privileged, Ports, Tags)"]
  Router --> YamlScan["YAML / K8s / Terraform Scanner (CIDR, IAM Wildcards, TLS, Pod Security)"]
  Router --> CloudRules["Cloud JSON Rules Engine (Storage, IAM, Network, Encryption, Logging)"]
  Router --> GitHub["Public GitHub Repo Fetcher (ungh.cc + raw.githubusercontent.com)"]

  GitHub --> Secrets
  GitHub --> DockerScan
  GitHub --> YamlScan
  GitHub --> CloudRules

  Secrets --> Score["Security Score & Grade Calculator (0-100 / A+ to F)"]
  DockerScan --> Score
  YamlScan --> Score
  CloudRules --> Score

  Score --> Output["Interactive Dashboard & JSON / CSV / Markdown / PDF Reports"]
```

---

## Key Capabilities

- **Strict Input Validation (`zod`)**: Schema-enforced request bodies, file uploads, query parameters, and route parameters across every endpoint with structured `400` diagnostic issue payloads and automatic in-memory secret field redaction.
- **Leaked Secrets Scanner** (`src/analyzer/scanners/secretScanner.js`): Detects AWS Keys (`AKIA`/`ASIA`), Google/Gemini Keys, OpenAI Keys, GitHub PATs, Stripe Live Keys, Private Cryptographic Keys, MongoDB/SQL/Redis URIs, Slack Tokens/Webhooks, Hardcoded Secrets, and `DEBUG=true` — **all evidence values are masked** (`AKIA************MPLE`).
- **Dockerfile & Docker Compose Auditor** (`src/analyzer/scanners/dockerfileScanner.js`): Flags root users (`USER root` / missing `USER`), mutable `:latest` tags, `privileged: true`, exposed DB/SSH ports (`22/3306/5432/6379/27017`), remote `ADD`, `curl | bash`, and missing `HEALTHCHECK`.
- **Kubernetes / Terraform / IaC Scanner** (`src/analyzer/scanners/yamlCloudScanner.js`): Detects `0.0.0.0/0` open CIDRs, wildcard IAM `"*"`, `hostNetwork` / `hostPID`, `allowPrivilegeEscalation`, `runAsNonRoot: false`, disabled TLS verification, and wildcard CORS.
- **Cloud JSON Rules Engine** (`src/analyzer/rules/`): Deep structural auditing of storage bucket ACLs/versioning/public-access prevention, IAM over-privilege & root attachments, security group ingress/egress exposure, VM/DB encryption at rest & in transit, and audit logging retention/SIEM export.
- **Public GitHub Repo Scanner** (`src/services/githubScanner.js`): Zero-auth `ungh.cc` + `raw.githubusercontent.com` fallback (`main`/`master`), checks `.gitignore` for `.env` exclusion, flags committed `.env` files, and computes an overall **Security Score (`0–100`) + Grade (`A+`–`F`)**.
- **Interactive OpenAPI 3.0.3 / Swagger Documentation**: Machine-readable spec at `GET /api/openapi.json` and interactive Swagger UI at `GET /api-docs`.

---

## Setup & Usage Guide

### 1. Local Setup

```bash
git clone https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer.git
cd Cloud-Configuration-Security-Analyzer
npm install
npm start
```

- **Web Dashboard:** `http://localhost:3000`
- **Interactive Swagger API Docs:** `http://localhost:3000/api-docs`
- **OpenAPI 3.0.3 JSON Spec:** `http://localhost:3000/api/openapi.json`
- **Health Telemetry:** `http://localhost:3000/health`

### 2. Linting, Automated Tests & Coverage

```bash
# Run ESLint across src/, tests/, and scripts/
npm run lint

# Run unit & Supertest integration suite
npm test

# Run full test suite with enforced >80% Jest coverage thresholds
npm run test:coverage

# Run CLI analyzer against sample cloud configurations
npm run analyze -- samples/safe-config.json
npm run analyze -- samples/risky-config.json
```

### 3. Docker & Docker Compose (Hardened Production Runtime)

The container uses a multi-stage `node:20-alpine` build (`npm ci --omit=dev`), runs as a non-root `appuser`, drops Linux capabilities (`cap_drop: ALL`), enforces `no-new-privileges:true`, and includes an automated `HEALTHCHECK`.

```bash
# Launch with Docker Compose (recommended)
docker compose up --build -d
docker compose ps
docker compose logs -f cloudguard

# Or build and run directly with Docker CLI
docker build -t cloudguard-security-analyzer:1.0.0 .
docker run -d --name cloudguard -p 3000:3000 cloudguard-security-analyzer:1.0.0
```

---

## API Reference Summary

Full interactive schemas and "Try it out" requests are available at **`http://localhost:3000/api-docs`**.

| Method | Endpoint | Description | Validation & Limits |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Service health, uptime, version, and heap/RSS memory stats | — |
| `GET` | `/api/openapi.json` | Raw OpenAPI 3.0.3 specification document | — |
| `GET` | `/api-docs` | Interactive Swagger UI explorer | Helmet CSP hardened |
| `POST` | `/api/analyze` | Audit Cloud JSON config (raw JSON body or `config_file` upload) | Zod `cloudConfigSchema`, max 5 MB |
| `GET` | `/api/analyses` | List recent in-memory cloud analysis summaries | Query `limit` (`1–50`, default `50`) |
| `GET` | `/api/analysis/:id` | Fetch full stored cloud analysis result by ID | Alphanumeric/UUID `id` (`1–64` chars) |
| `GET` | `/api/report/:analysisId` | Download audit report attachment (`json` or `csv`) | Query `format` (`json` \| `csv`) |
| `GET` | `/api/scan/samples` | Fetch built-in demo presets and recommended `.gitignore` | — |
| `POST` | `/api/scan/text` | Scan `.env`, `Dockerfile`, Compose, YAML, Terraform, or JSON text | Zod `textScanSchema`, max 350 KB |
| `POST` | `/api/scan/files` | Batch-scan multiple configuration / IaC files (`1–20` files) | Zod `multiFileScanSchema`, 350 KB/file |
| `POST` | `/api/scan/github` | Scan public GitHub repository (`repoUrl` or `{ owner, repo }`) | Zod `githubScanSchema` |

---

## Test & Coverage Metrics

**5 Test Suites — 66 / 66 Tests Passing** (`npm run test:coverage`). Jest enforces `>80%` coverage thresholds across statements, branches, functions, and lines:

| Module Group | Statements | Branches | Functions | Lines |
| :--- | :---: | :---: | :---: | :---: |
| **All Files (`src/**`)** | **99.28%** | **89.54%** | **99.05%** | **99.40%** |
| **Core Scanners (`src/analyzer/scanners/**`)** | 100.00% | 97.46% | 100.00% | 100.00% |
| **Cloud Security Rules (`src/analyzer/rules/**`)** | 100.00% | 87.62% | 100.00% | 100.00% |
| **Zod Validation & Middleware (`src/middleware/**`)** | 99.27% | 88.69% | 100.00% | 99.24% |
| **Express Routes & GitHub Service (`src/routes/**`, `src/services/**`)** | 98.37% | 88.14% | 97.22% | 98.82% |

---

## License

MIT
