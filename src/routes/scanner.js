const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { compareSeverity, SEVERITY } = require('../analyzer/severity');
const { scanSingleFile, scanGitHubRepo } = require('../services/githubScanner');
const { computeSecurityScore, RECOMMENDED_GITIGNORE } = require('../analyzer/scanners/scoreCalculator');
const { validateRequest, schemas } = require('../middleware/validation');

const router = express.Router();

const DEMO_SAMPLES = [
  {
    id: 'vulnerable-env',
    label: 'Leaked .env Secrets',
    fileName: '.env',
    content: [
      'PORT=3000',
      'DEBUG=true',
      'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      'GEMINI_API_KEY=AIzaSyDummySampleKeyForTestingPurposes12345',
      'MONGO_URI=mongodb+srv://admin:SuperSecretPass99@cluster0.example.mongodb.net/prod',
      'JWT_SECRET=my_super_weak_hardcoded_jwt_secret_123',
      'CORS_ORIGIN=*',
    ].join('\n'),
  },
  {
    id: 'insecure-dockerfile',
    label: 'Insecure Dockerfile',
    fileName: 'Dockerfile',
    content: [
      'FROM node:latest',
      'WORKDIR /app',
      'ADD https://example.com/setup.sh /tmp/setup.sh',
      'RUN curl -fsSL https://example.com/install.sh | bash',
      'COPY . .',
      'USER root',
      'ENV DB_PASSWORD=hardcoded_password_123',
      'EXPOSE 3000 22',
      'CMD ["node", "server.js"]',
    ].join('\n'),
  },
  {
    id: 'risky-compose',
    label: 'Risky Docker Compose',
    fileName: 'docker-compose.yml',
    content: [
      'services:',
      '  api:',
      '    image: myapp/api:latest',
      '    privileged: true',
      '    ports:',
      '      - "0.0.0.0:27017:27017"',
      '    environment:',
      '      - DEBUG=true',
      '      - ADMIN_PASSWORD=admin123456',
    ].join('\n'),
  },
  {
    id: 'risky-k8s',
    label: 'Risky Kubernetes / IAM YAML',
    fileName: 'deployment.yaml',
    content: [
      'apiVersion: apps/v1',
      'kind: Deployment',
      'spec:',
      '  template:',
      '    spec:',
      '      hostNetwork: true',
      '      securityContext:',
      '        runAsNonRoot: false',
      '      containers:',
      '        - name: web',
      '          securityContext:',
      '            allowPrivilegeEscalation: true',
      '          env:',
      '            - name: ALLOWED_CIDR',
      '              value: 0.0.0.0/0',
      '            - name: Action',
      '              value: "*"',
    ].join('\n'),
  },
];

function buildScanPayload({ findings, scannedFiles, target, mode }) {
  findings.sort(compareSeverity);

  const analysisId = uuidv4();
  const timestamp = new Date().toISOString();
  findings.forEach((f, i) => {
    f.id = `${analysisId.slice(0, 8)}-F${String(i + 1).padStart(3, '0')}`;
  });

  const { score, grade } = computeSecurityScore(findings);
  return {
    analysisId,
    timestamp,
    target,
    mode,
    scannedFiles,
    score,
    grade,
    recommendedGitignore: RECOMMENDED_GITIGNORE,
    summary: {
      total: findings.length,
      bySeverity: {
        [SEVERITY.CRITICAL]: findings.filter((f) => f.severity === SEVERITY.CRITICAL).length,
        [SEVERITY.HIGH]: findings.filter((f) => f.severity === SEVERITY.HIGH).length,
        [SEVERITY.MEDIUM]: findings.filter((f) => f.severity === SEVERITY.MEDIUM).length,
        [SEVERITY.LOW]: findings.filter((f) => f.severity === SEVERITY.LOW).length,
        [SEVERITY.INFO]: findings.filter((f) => f.severity === SEVERITY.INFO).length,
      },
      resourceTypes: [...new Set(findings.map((f) => f.resourceType))],
      analyzedAt: timestamp,
    },
    findings,
  };
}

router.get('/samples', (_req, res) => {
  res.json({ samples: DEMO_SAMPLES, recommendedGitignore: RECOMMENDED_GITIGNORE });
});

router.post(
  '/text',
  validateRequest({ body: schemas.textScanSchema }),
  (req, res, next) => {
    try {
      const { content, fileName } = req.body;
      const findings = scanSingleFile(fileName, content);
      const payload = buildScanPayload({
        findings,
        scannedFiles: [fileName],
        target: fileName,
        mode: 'text',
      });
      return res.status(200).json(payload);
    } catch (err) {
      return next(err);
    }
  }
);

router.post(
  '/files',
  validateRequest({ body: schemas.multiFileScanSchema }),
  (req, res, next) => {
    try {
      const { files } = req.body;
      const allFindings = [];
      const scannedFiles = [];

      for (const file of files) {
        const safeName = file.fileName.slice(0, 80);
        scannedFiles.push(safeName);
        allFindings.push(...scanSingleFile(safeName, file.content));
      }

      const payload = buildScanPayload({
        findings: allFindings,
        scannedFiles,
        target: scannedFiles.length === 1 ? scannedFiles[0] : `${scannedFiles.length} files`,
        mode: 'files',
      });
      return res.status(200).json(payload);
    } catch (err) {
      return next(err);
    }
  }
);

router.post(
  '/github',
  validateRequest({ body: schemas.githubScanSchema }),
  async (req, res) => {
    try {
      const { repoUrl } = req.body;
      const result = await scanGitHubRepo(repoUrl);
      return res.status(200).json(result);
    } catch (err) {
      return res.status(400).json({
        error: err.message || 'Could not scan GitHub repository.',
        details: {},
      });
    }
  }
);

module.exports = router;
