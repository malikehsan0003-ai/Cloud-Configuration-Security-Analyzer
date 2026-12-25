const { SEVERITY } = require('../severity');

function scanDockerfile(content, fileName = 'Dockerfile') {
  const findings = [];
  const text = String(content || '');
  const lines = text.split(/\r?\n/);
  const isCompose = /docker-compose|compose\.ya?ml/i.test(fileName) || /^\s*services\s*:/m.test(text);

  if (isCompose) {
    lines.forEach((line, idx) => {
      const l = line.trim();
      if (l.startsWith('#')) return;

      if (/privileged\s*:\s*true/i.test(l)) {
        findings.push({
          ruleId: 'DKR-PRIVILEGED',
          resourceType: 'Container',
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: SEVERITY.CRITICAL,
          title: 'Privileged Container Mode Enabled',
          explanation: `Container runs with full host privileges (privileged: true) at line ${idx + 1}.`,
          evidence: l,
          impact: 'A container escape gives attackers full root control of the underlying host machine.',
          remediation: 'Remove "privileged: true" and grant only specific Linux capabilities using cap_add.',
          status: 'OPEN',
        });
      }

      if (/['"]?(?:0\.0\.0\.0:)?(22|3306|5432|6379|27017):/i.test(l)) {
        findings.push({
          ruleId: 'DKR-EXPOSED-DB-PORT',
          resourceType: 'Network',
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: SEVERITY.HIGH,
          title: 'Sensitive Service Port Exposed',
          explanation: `Database/SSH port exposed directly on host network (${l}).`,
          evidence: l,
          impact: 'Exposes internal databases or SSH services to brute-force and unauthorized access.',
          remediation: 'Bind to 127.0.0.1 (e.g., "127.0.0.1:5432:5432") or keep services on an internal Docker network.',
          status: 'OPEN',
        });
      }

      if (/image\s*:\s*\S+:latest\b/i.test(l)) {
        findings.push({
          ruleId: 'DKR-LATEST-TAG',
          resourceType: 'Container',
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: SEVERITY.MEDIUM,
          title: 'Unpinned ":latest" Docker Image Tag',
          explanation: `Service uses mutable ":latest" tag at line ${idx + 1}.`,
          evidence: l,
          impact: 'Unpredictable updates can introduce breaking changes or unvetted vulnerabilities.',
          remediation: 'Pin images to an immutable version tag (e.g., node:20.18-alpine) or SHA256 digest.',
          status: 'OPEN',
        });
      }
    });
    return findings;
  }

  let hasUser = false;
  let hasHealthcheck = false;

  lines.forEach((line, idx) => {
    const l = line.trim();
    if (!l || l.startsWith('#')) return;

    if (/^USER\s+/i.test(l)) {
      hasUser = true;
      if (/^USER\s+(root|0)\b/i.test(l)) {
        findings.push({
          ruleId: 'DKR-ROOT-USER',
          resourceType: 'Container',
          resourceId: `${fileName}:L${idx + 1}`,
          file: fileName,
          line: idx + 1,
          severity: SEVERITY.HIGH,
          title: 'Container Explicitly Runs as Root',
          explanation: `Dockerfile switches to root user at line ${idx + 1}.`,
          evidence: l,
          impact: 'If the app is compromised, attackers gain root privileges inside the container.',
          remediation: 'Add a non-root user (e.g., USER node) before CMD/ENTRYPOINT.',
          status: 'OPEN',
        });
      }
    }

    if (/^HEALTHCHECK\s+/i.test(l)) hasHealthcheck = true;

    if (/^FROM\s+\S+:latest\b/i.test(l) || /^FROM\s+[a-z0-9._\/-]+\s*$/i.test(l)) {
      findings.push({
        ruleId: 'DKR-UNPINNED-BASE',
        resourceType: 'Container',
        resourceId: `${fileName}:L${idx + 1}`,
        file: fileName,
        line: idx + 1,
        severity: SEVERITY.MEDIUM,
        title: 'Base Image Missing Pinned Version Tag',
        explanation: `FROM instruction at line ${idx + 1} uses :latest or no tag.`,
        evidence: l,
        impact: 'Builds are non-reproducible and may silently pull vulnerable image updates.',
        remediation: 'Pin to a specific minimal image (e.g., FROM node:20-alpine).',
        status: 'OPEN',
      });
    }

    if (/^ADD\s+https?:\/\//i.test(l)) {
      findings.push({
        ruleId: 'DKR-REMOTE-ADD',
        resourceType: 'Container',
        resourceId: `${fileName}:L${idx + 1}`,
        file: fileName,
        line: idx + 1,
        severity: SEVERITY.MEDIUM,
        title: 'Remote URL Fetched with ADD',
        explanation: `Line ${idx + 1} uses ADD with a remote URL without checksum verification.`,
        evidence: l,
        impact: 'Risk of supply-chain tampering or man-in-the-middle artifact replacement.',
        remediation: 'Use curl/wget with TLS + SHA256 checksum verification, or COPY local verified files.',
        status: 'OPEN',
      });
    }

    if (/(curl|wget).*?\|\s*(sh|bash)/i.test(l)) {
      findings.push({
        ruleId: 'DKR-PIPE-SHELL',
        resourceType: 'Container',
        resourceId: `${fileName}:L${idx + 1}`,
        file: fileName,
        line: idx + 1,
        severity: SEVERITY.HIGH,
        title: 'Piping Remote Script Directly into Shell',
        explanation: `Remote script executed directly in shell at line ${idx + 1}.`,
        evidence: l.slice(0, 80),
        impact: 'Unverified remote code execution during image build.',
        remediation: 'Download the script first, verify its signature/checksum, then execute.',
        status: 'OPEN',
      });
    }
  });

  if (!hasUser) {
    findings.push({
      ruleId: 'DKR-NO-USER',
      resourceType: 'Container',
      resourceId: fileName,
      file: fileName,
      line: 1,
      severity: SEVERITY.HIGH,
      title: 'No Non-Root USER Defined in Dockerfile',
      explanation: `${fileName} does not specify a non-root USER, so it runs as root by default.`,
      evidence: 'Missing USER directive',
      impact: 'Increases blast radius if the application process is exploited.',
      remediation: 'Add "RUN adduser -D appuser" and "USER appuser" (or "USER node") before CMD.',
      status: 'OPEN',
    });
  }

  if (!hasHealthcheck) {
    findings.push({
      ruleId: 'DKR-NO-HEALTHCHECK',
      resourceType: 'Container',
      resourceId: fileName,
      file: fileName,
      line: 1,
      severity: SEVERITY.LOW,
      title: 'Missing HEALTHCHECK Instruction',
      explanation: `${fileName} lacks a HEALTHCHECK directive for container orchestrators.`,
      evidence: 'Missing HEALTHCHECK',
      impact: 'Unhealthy or hung containers may continue receiving live traffic.',
      remediation: 'Add HEALTHCHECK CMD curl -f http://localhost:3000/health || exit 1.',
      status: 'OPEN',
    });
  }

  return findings;
}

module.exports = { scanDockerfile };
