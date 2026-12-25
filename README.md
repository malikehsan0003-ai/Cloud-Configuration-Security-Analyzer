# CloudGuard — Cloud, .env & GitHub Repo Security Scanner

**Live Demo:** [https://cloudguard-security-scanner.onrender.com](https://cloudguard-security-scanner.onrender.com)

![CloudGuard Showcase Banner](./assets/cloudguard-banner.jpg)

A full-stack, zero-cost **DevSecOps Security Scanner & Web Dashboard** built with **Node.js, Express, Helmet, and Jest**. Scan **`.env` files, `Dockerfile`, `docker-compose.yml`, Kubernetes YAML, Terraform, Cloud JSON configs, and public GitHub repositories** for leaked secrets and misconfigurations in seconds.

## Key Features
- **Leaked Secrets Scanner** (`src/analyzer/scanners/secretScanner.js`): Detects AWS Keys, Gemini/OpenAI Keys, GitHub Tokens, Stripe Keys, MongoDB/SQL URIs, Slack Tokens, Private Keys, Hardcoded Passwords & `DEBUG=true` — **all values are safely masked** (`AKIA****MPLE`).
- **Dockerfile & Docker Compose Auditor** (`dockerfileScanner.js`): Flags root users, `:latest` tags, `privileged: true`, exposed DB/SSH ports (`22/3306/5432/6379/27017`), `curl | bash`, and missing `HEALTHCHECK`.
- **Kubernetes / Terraform / IAM YAML Scanner** (`yamlCloudScanner.js`): Detects `0.0.0.0/0` open CIDR, wildcard IAM `"*"`, `hostNetwork`, `allowPrivilegeEscalation`, disabled TLS verification & wildcard CORS.
- **Cloud JSON Rules Engine** (`src/analyzer/rules/`): Storage public access, IAM over-privilege, network exposure, encryption at rest/in transit, and audit logging compliance.
- **Public GitHub Repo Scanner** (`src/services/githubScanner.js`): Zero-auth `ungh.cc` + `raw.githubusercontent.com` fallback (avoids shared-IP `HTTP 403` rate limits), checks `.gitignore` for `.env` exclusion, and computes **Security Score (`0–100`) + Grade (`A+`–`F`)**.
- **Privacy-First & Client-Ready Exports**: 100% in-memory scanning (never stores uploaded files). Copy Safe `.gitignore`, Export Markdown / JSON, or Print / Save PDF Audit Report.

## Quick Start
```bash
npm install
npm start
```
Runs at **http://localhost:3000** (Health check: `GET /health`).

## Automated Tests
```bash
npm test
```
**4 Test Suites — 45 / 45 Tests Passed** (validation, secret masking, cloud rules, Dockerfile/YAML scanners, score calculator, and API endpoints).

## Docker (Hardened Production Build)
Multi-stage `node:20-alpine` image running as non-root `appuser` with built-in `HEALTHCHECK`:
```bash
docker build -t cloudguard-security-scanner .
docker run -p 3000:3000 cloudguard-security-scanner
```
