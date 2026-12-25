const { SEVERITY } = require('../severity');

const YAML_RULES = [
  {
    ruleId: 'IAC-OPEN-CIDR',
    resourceType: 'Network',
    title: 'Overly Permissive 0.0.0.0/0 Network Access',
    severity: SEVERITY.HIGH,
    regex: /0\.0\.0\.0\/0/g,
    impact: 'Allows unrestricted inbound or outbound traffic from the entire public internet.',
    remediation: 'Restrict CIDR blocks to specific office/VPN IP ranges or internal VPC subnets.',
  },
  {
    ruleId: 'IAC-WILDCARD-IAM',
    resourceType: 'IAM',
    title: 'Wildcard IAM Permission Detected',
    severity: SEVERITY.CRITICAL,
    regex: /["']?(?:Action|actions)["']?\s*[:=]\s*\[?\s*["']\*["']/gi,
    impact: 'Grants overly broad administrative privileges violating least-privilege principles.',
    remediation: 'Replace "*" with explicit minimum required actions (e.g., s3:GetObject).',
  },
  {
    ruleId: 'K8S-HOST-NETWORK',
    resourceType: 'Kubernetes',
    title: 'hostNetwork / hostPID Enabled',
    severity: SEVERITY.HIGH,
    regex: /\b(hostNetwork|hostPID)\s*:\s*true/gi,
    impact: 'Bypasses pod isolation and exposes host network interfaces or processes.',
    remediation: 'Set hostNetwork: false and hostPID: false unless strictly required.',
  },
  {
    ruleId: 'K8S-PRIV-ESCALATION',
    resourceType: 'Kubernetes',
    title: 'Privilege Escalation Allowed',
    severity: SEVERITY.HIGH,
    regex: /allowPrivilegeEscalation\s*:\s*true/gi,
    impact: 'Processes inside the pod can gain higher privileges than their parent process.',
    remediation: 'Explicitly set securityContext.allowPrivilegeEscalation: false.',
  },
  {
    ruleId: 'K8S-RUN-AS-ROOT',
    resourceType: 'Kubernetes',
    title: 'Container Allowed to Run as Root',
    severity: SEVERITY.MEDIUM,
    regex: /runAsNonRoot\s*:\s*false/gi,
    impact: 'Increases potential impact of container compromise.',
    remediation: 'Set securityContext.runAsNonRoot: true and assign a non-zero runAsUser.',
  },
  {
    ruleId: 'TLS-DISABLED',
    resourceType: 'Encryption',
    title: 'TLS / SSL Certificate Verification Disabled',
    severity: SEVERITY.HIGH,
    regex: /(?:rejectUnauthorized|verify_ssl|ssl_verify|insecure_skip_verify)\s*[:=]\s*(?:false|0)/gi,
    impact: 'Vulnerable to Man-in-the-Middle (MitM) interception attacks.',
    remediation: 'Always enable TLS certificate verification in production.',
  },
  {
    ruleId: 'CORS-WILDCARD',
    resourceType: 'Network',
    title: 'Wildcard CORS Origin ("*") Detected',
    severity: SEVERITY.LOW,
    regex: /Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]/gi,
    impact: 'Any external website can issue cross-origin requests to this API.',
    remediation: 'Restrict CORS origin to trusted frontend domains.',
  },
];

function scanYamlOrCode(content, fileName = 'config.yaml') {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

    for (const rule of YAML_RULES) {
      rule.regex.lastIndex = 0;
      if (rule.regex.test(line)) {
        findings.push({
          ruleId: rule.ruleId,
          resourceType: rule.resourceType,
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: rule.severity,
          title: rule.title,
          explanation: `${rule.title} found on line ${idx + 1} of ${fileName}.`,
          evidence: trimmed.slice(0, 90),
          impact: rule.impact,
          remediation: rule.remediation,
          status: 'OPEN',
        });
      }
    }
  });

  return findings;
}

module.exports = { scanYamlOrCode };
