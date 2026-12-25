const { SEVERITY } = require('../severity');

function maskSecret(raw = '') {
  const s = String(raw || '').trim();
  if (s.length <= 8) return '****';
  return `${s.slice(0, 4)}${'*'.repeat(Math.min(12, s.length - 8))}${s.slice(-4)}`;
}

const SECRET_PATTERNS = [
  {
    ruleId: 'SEC-AWS-KEY',
    title: 'AWS Access Key ID Exposed',
    severity: SEVERITY.CRITICAL,
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    impact: 'Attackers can authenticate to AWS services, spin up compute instances, or exfiltrate S3 data.',
    remediation: 'Revoke the key immediately in AWS IAM, rotate credentials, and use IAM Roles or AWS Secrets Manager.',
  },
  {
    ruleId: 'SEC-GEMINI-KEY',
    title: 'Google / Gemini API Key Exposed',
    severity: SEVERITY.CRITICAL,
    regex: /\bAIza[0-9A-Za-z_-]{32,40}\b/g,
    impact: 'Anyone can abuse your API quota, rack up billing charges, or access restricted Google APIs.',
    remediation: 'Regenerate the key in Google AI Studio / Cloud Console, restrict HTTP referrers/APIs, and store in .env (gitignored).',
  },
  {
    ruleId: 'SEC-OPENAI-KEY',
    title: 'OpenAI API Key Exposed',
    severity: SEVERITY.CRITICAL,
    regex: /\bsk-(?:proj-)?[0-9A-Za-z_-]{20,}\b/g,
    impact: 'Unauthorized LLM usage and billing exhaustion.',
    remediation: 'Revoke the key in OpenAI dashboard immediately and load it via server environment variables.',
  },
  {
    ruleId: 'SEC-GITHUB-TOKEN',
    title: 'GitHub Personal Access Token Exposed',
    severity: SEVERITY.CRITICAL,
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
    impact: 'Attackers may push malicious code, steal private repositories, or compromise CI/CD pipelines.',
    remediation: 'Revoke the token in GitHub Developer Settings and replace with short-lived fine-grained tokens.',
  },
  {
    ruleId: 'SEC-STRIPE-KEY',
    title: 'Stripe Live Secret Key Exposed',
    severity: SEVERITY.CRITICAL,
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g,
    impact: 'Direct compromise of payment processing, customer data, and refunds.',
    remediation: 'Roll the API key in Stripe Dashboard immediately and restrict server-side secret access.',
  },
  {
    ruleId: 'SEC-PRIVATE-KEY',
    title: 'Private Cryptographic Key Committed',
    severity: SEVERITY.CRITICAL,
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    impact: 'Full impersonation of servers, SSH hosts, or TLS certificates.',
    remediation: 'Remove from git history (git filter-repo), regenerate the key pair, and use a secret vault.',
  },
  {
    ruleId: 'SEC-MONGO-URI',
    title: 'MongoDB URI with Credentials Exposed',
    severity: SEVERITY.HIGH,
    regex: /mongodb(?:\+srv)?:\/\/[^:\s'"`]+:[^@\s'"`]+@[^\s'"`]+/gi,
    impact: 'Unauthorized read/write/drop access to your production database.',
    remediation: 'Rotate the database user password, restrict IP allowlists, and inject MONGO_URI via runtime env vars.',
  },
  {
    ruleId: 'SEC-SQL-URI',
    title: 'Database Connection String with Password',
    severity: SEVERITY.HIGH,
    regex: /(?:postgres(?:ql)?|mysql|redis):\/\/[^:\s'"`]+:[^@\s'"`]+@[^\s'"`]+/gi,
    impact: 'Attackers can connect directly to your database or cache instance.',
    remediation: 'Move connection strings to environment variables and rotate the exposed password.',
  },
  {
    ruleId: 'SEC-SLACK-TOKEN',
    title: 'Slack Token or Webhook URL Exposed',
    severity: SEVERITY.HIGH,
    regex: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b|https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+/g,
    impact: 'Attackers can post phishing messages or read private Slack channels.',
    remediation: 'Revoke the Slack app token/webhook immediately and store securely in secrets manager.',
  },
  {
    ruleId: 'SEC-GENERIC-SECRET',
    title: 'Hardcoded Secret / Password Assignment',
    severity: SEVERITY.HIGH,
    regex: /(?:^|\s)(?:export\s+)?(JWT_SECRET|SESSION_SECRET|API_SECRET|AWS_SECRET_ACCESS_KEY|DB_PASSWORD|DATABASE_PASSWORD|ADMIN_PASSWORD|SMTP_PASS|EMAIL_PASS|SECRET_KEY)\s*[:=]\s*['"]?([^\s'"#]{8,})['"]?/gim,
    impact: 'Hardcoded credentials in source or committed .env files can be scraped automatically by bots.',
    remediation: 'Use placeholder values in .env.example and supply real secrets only via deployment environment variables.',
    isAssignment: true,
  },
  {
    ruleId: 'SEC-DEBUG-FLAG',
    title: 'Debug Mode Enabled in Configuration',
    severity: SEVERITY.MEDIUM,
    regex: /(?:^|\s)(?:DEBUG|APP_DEBUG)\s*[:=]\s*['"]?(?:true|1|yes|on)['"]?/gim,
    impact: 'Debug mode can expose stack traces, internal paths, and environment variables to attackers.',
    remediation: 'Set DEBUG=false in production environments.',
  },
];

const PLACEHOLDER_RE = /^(your[_-]|example|changeme|placeholder|xxx+|\*\*\*+|replace|<.*>|\$\{.*\}|process\.env)/i;

function scanSecrets(content, fileName = 'pasted-config') {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

    for (const p of SECRET_PATTERNS) {
      p.regex.lastIndex = 0;
      let match;
      while ((match = p.regex.exec(line)) !== null) {
        const candidate = p.isAssignment ? match[2] : match[0];
        if (!candidate || PLACEHOLDER_RE.test(candidate)) continue;

        findings.push({
          ruleId: p.ruleId,
          resourceType: 'Secret',
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: p.severity,
          title: p.title,
          explanation: `Detected potential secret match (${maskSecret(candidate)}) on line ${idx + 1} of ${fileName}.`,
          evidence: maskSecret(candidate),
          impact: p.impact,
          remediation: p.remediation,
          status: 'OPEN',
        });
      }
    }
  });

  return findings;
}

module.exports = { scanSecrets, maskSecret };
