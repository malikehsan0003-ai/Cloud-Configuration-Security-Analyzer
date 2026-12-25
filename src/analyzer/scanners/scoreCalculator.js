const { SEVERITY } = require('../severity');

const PENALTIES = {
  [SEVERITY.CRITICAL]: 25,
  [SEVERITY.HIGH]: 14,
  [SEVERITY.MEDIUM]: 7,
  [SEVERITY.LOW]: 3,
  [SEVERITY.INFO]: 0,
};

function computeSecurityScore(findings = []) {
  let penalty = 0;
  for (const f of findings) {
    penalty += PENALTIES[f.severity] ?? 0;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'A+';
  if (score < 40) grade = 'F';
  else if (score < 55) grade = 'D';
  else if (score < 70) grade = 'C';
  else if (score < 85) grade = 'B';
  else if (score < 95) grade = 'A';
  return { score, grade };
}

const RECOMMENDED_GITIGNORE = `# Environment & Secrets
.env
.env.*
!.env.example
*.pem
*.key
*.p12
credentials.json
service-account*.json

# Dependencies & Build Artifacts
node_modules/
dist/
build/
.DS_Store
*.log`;

module.exports = { computeSecurityScore, RECOMMENDED_GITIGNORE };
