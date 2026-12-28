const { v4: uuidv4 } = require('uuid');
const { analyzeConfig } = require('../analyzer');
const { compareSeverity, SEVERITY } = require('../analyzer/severity');
const { scanSecrets } = require('../analyzer/scanners/secretScanner');
const { scanDockerfile } = require('../analyzer/scanners/dockerfileScanner');
const { scanYamlOrCode } = require('../analyzer/scanners/yamlCloudScanner');
const { computeSecurityScore, RECOMMENDED_GITIGNORE } = require('../analyzer/scanners/scoreCalculator');

const CANDIDATE_FILES = [
  '.gitignore',
  '.env',
  '.env.local',
  '.env.production',
  '.env.example',
  'Dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'render.yaml',
  'package.json',
  'main.tf',
  'iam.json',
  'k8s/deployment.yaml',
];

function parseRepoInput(input = '') {
  const cleaned = String(input || '')
    .trim()
    .replace(/\/+$/, '')
    .replace(/\.git$/i, '')
    .replace(/\/+$/, '');
  const m =
    cleaned.match(/^https?:\/\/(?:www\.)?github\.com\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)(?:\/.*)?$/i) ||
    cleaned.match(/^github\.com\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)(?:\/.*)?$/i) ||
    cleaned.match(/^([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)$/);
  if (!m) return null;
  const owner = m[1];
  const repo = m[2];
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') return null;
  return { owner, repo };
}

async function fetchText(url, ms = 5500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'CloudGuard-Security-Scanner/2.0' },
    });
    if (!res.ok) return null;
    const text = await res.text();
    if (text.length > 250_000) return text.slice(0, 250_000);
    return text;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function detectDefaultBranch(owner, repo) {
  // Primary: zero-auth ungh.cc (avoids Render shared-IP GitHub HTTP 403!)
  const unghText = await fetchText(`https://ungh.cc/repos/${owner}/${repo}`, 5000);
  if (unghText) {
    try {
      const parsed = JSON.parse(unghText);
      if (parsed?.repo?.defaultBranch) return parsed.repo.defaultBranch;
    } catch {}
  }
  return 'main';
}

const NON_CLOUD_JSON_RE = /(?:^|\/)(package(-lock)?|tsconfig|jsconfig|\.eslintrc|composer|manifest)\.json$/i;
const CLOUD_CONFIG_KEYS = [
  'storage',
  'storage_buckets',
  'buckets',
  'iam',
  'iam_policies',
  'policies',
  'network',
  'security_groups',
  'firewall_rules',
  'encryption',
  'databases',
  'vms',
  'compute',
  'logging',
];

function isCloudConfigJson(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  return CLOUD_CONFIG_KEYS.some((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

function scanSingleFile(fileName, content) {
  const findings = [];
  const lower = String(fileName || '').toLowerCase();

  findings.push(...scanSecrets(content, fileName));

  if (lower.includes('dockerfile') || lower.includes('compose')) {
    findings.push(...scanDockerfile(content, fileName));
  }

  let handledAsCloudJson = false;
  if (lower.endsWith('.json') && !NON_CLOUD_JSON_RE.test(lower)) {
    try {
      const jsonObj = JSON.parse(content);
      if (isCloudConfigJson(jsonObj)) {
        handledAsCloudJson = true;
        const cloudRes = analyzeConfig(jsonObj);
        cloudRes.findings.forEach((f) => {
          f.file = fileName;
          f.line = 1;
          findings.push(f);
        });
      }
    } catch {
      // Non-standard JSON ignored cleanly
    }
  }

  // Run YAML/IaC text rules only if not already deeply parsed by Cloud JSON analyzer (avoids duplicate alerts)
  if (!handledAsCloudJson && (/\.(ya?ml|tf|hcl|js|ts|py|env)$/i.test(lower) || lower.endsWith('.env') || lower.includes('config'))) {
    findings.push(...scanYamlOrCode(content, fileName));
  }

  return findings;
}

async function scanGitHubRepo(repoInput) {
  const parsed = parseRepoInput(repoInput);
  if (!parsed) {
    throw new Error('Invalid GitHub repository URL. Example: https://github.com/owner/repo');
  }

  const { owner, repo } = parsed;
  const branch = await detectDefaultBranch(owner, repo);
  const rawBase = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}`;

  const fetched = await Promise.all(
    CANDIDATE_FILES.map(async (filePath) => {
      const content = await fetchText(`${rawBase}/${filePath}`, 5500);
      return content !== null ? { filePath, content } : null;
    })
  );

  let files = fetched.filter(Boolean);

  // Fallback to "master" branch if nothing found on "main"
  if (!files.length && branch === 'main') {
    const masterBase = `https://raw.githubusercontent.com/${owner}/${repo}/master`;
    const retry = await Promise.all(
      CANDIDATE_FILES.map(async (filePath) => {
        const content = await fetchText(`${masterBase}/${filePath}`, 5000);
        return content !== null ? { filePath, content } : null;
      })
    );
    files = retry.filter(Boolean);
  }

  if (!files.length) {
    throw new Error(
      `No scannable public config files found in ${owner}/${repo}. Make sure the repository is Public and exists.`
    );
  }

  const allFindings = [];
  const scannedFiles = [];

  for (const { filePath, content } of files) {
    scannedFiles.push(filePath);
    if (filePath === '.gitignore') {
      const hasEnvIgnore = /^\s*\.env\b/m.test(content);
      if (!hasEnvIgnore) {
        allFindings.push({
          ruleId: 'GIT-ENV-NOT-IGNORED',
          resourceType: 'Repository',
          resourceId: '.gitignore',
          file: '.gitignore',
          line: 1,
          severity: SEVERITY.HIGH,
          title: '.gitignore Does Not Exclude .env Files',
          explanation: 'Your .gitignore file does not contain a rule ignoring .env files.',
          evidence: 'Missing ".env" entry',
          impact: 'Developers may accidentally commit API keys and database credentials to GitHub.',
          remediation: 'Add ".env" and ".env.*" (with "!.env.example") to your .gitignore immediately.',
          status: 'OPEN',
        });
      }
      continue;
    }

    if (/^\.env(\.local|\.production)?$/i.test(filePath)) {
      allFindings.push({
        ruleId: 'GIT-ENV-COMMITTED',
        resourceType: 'Repository',
        resourceId: filePath,
        file: filePath,
        line: 1,
        severity: SEVERITY.CRITICAL,
        title: `Committed ${filePath} File Detected in Public Repo`,
        explanation: `The file "${filePath}" is publicly readable on GitHub.`,
        evidence: filePath,
        impact: 'All credentials and secrets inside this file are exposed to automated scrapers.',
        remediation: `Remove ${filePath} from git tracking (git rm --cached ${filePath}), add it to .gitignore, and rotate every key inside.`,
        status: 'OPEN',
      });
    }

    allFindings.push(...scanSingleFile(filePath, content));
  }

  if (!scannedFiles.includes('.gitignore')) {
    allFindings.push({
      ruleId: 'GIT-NO-GITIGNORE',
      resourceType: 'Repository',
      resourceId: `${owner}/${repo}`,
      file: '.gitignore',
      line: 1,
      severity: SEVERITY.MEDIUM,
      title: 'Missing .gitignore File',
      explanation: 'Repository has no root .gitignore file.',
      evidence: 'Not found',
      impact: 'High risk of accidentally committing .env files, private keys, or node_modules.',
      remediation: 'Add a root .gitignore file excluding .env, *.pem, *.key, and build artifacts.',
      status: 'OPEN',
    });
  }

  allFindings.sort(compareSeverity);
  const analysisId = uuidv4();
  allFindings.forEach((f, i) => {
    f.id = `${analysisId.slice(0, 8)}-F${String(i + 1).padStart(3, '0')}`;
  });

  const { score, grade } = computeSecurityScore(allFindings);
  return {
    analysisId,
    timestamp: new Date().toISOString(),
    target: `https://github.com/${owner}/${repo}`,
    branch,
    mode: 'github',
    scannedFiles,
    score,
    grade,
    recommendedGitignore: RECOMMENDED_GITIGNORE,
    summary: {
      total: allFindings.length,
      bySeverity: {
        [SEVERITY.CRITICAL]: allFindings.filter((f) => f.severity === SEVERITY.CRITICAL).length,
        [SEVERITY.HIGH]: allFindings.filter((f) => f.severity === SEVERITY.HIGH).length,
        [SEVERITY.MEDIUM]: allFindings.filter((f) => f.severity === SEVERITY.MEDIUM).length,
        [SEVERITY.LOW]: allFindings.filter((f) => f.severity === SEVERITY.LOW).length,
        [SEVERITY.INFO]: allFindings.filter((f) => f.severity === SEVERITY.INFO).length,
      },
      resourceTypes: [...new Set(allFindings.map((f) => f.resourceType))],
      analyzedAt: new Date().toISOString(),
    },
    findings: allFindings,
  };
}

module.exports = {
  scanSingleFile,
  scanGitHubRepo,
  parseRepoInput,
  fetchText,
  detectDefaultBranch,
  isCloudConfigJson,
  CANDIDATE_FILES,
};
