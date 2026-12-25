const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { compareSeverity, SEVERITY } = require('../analyzer/severity');
const { scanSingleFile, scanGitHubRepo } = require('../services/githubScanner');
const { computeSecurityScore, RECOMMENDED_GITIGNORE } = require('../analyzer/scanners/scoreCalculator');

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

router.get('/samples', (_req, res) => {
  res.json({ samples: DEMO_SAMPLES, recommendedGitignore: RECOMMENDED_GITIGNORE });
});

router.post('/text', (req, res, next) => {
  try {
    const { content = '', fileName = 'config.env' } = req.body || {};
    const text = String(content || '');
    if (!text.trim()) {
      return res.status(400).json({ error: 'Please paste configuration, .env, Dockerfile, YAML, or JSON content to scan.' });
    }
    if (text.length > 350_000) {
      return res.status(413).json({ error: 'Input is too large (max 350 KB).' });
    }

    const safeFileName = String(fileName || 'pasted-config').trim().slice(0, 80) || 'pasted-config';
    const findings = scanSingleFile(safeFileName, text);
    findings.sort(compareSeverity);

    const analysisId = uuidv4();
    findings.forEach((f, i) => {
      f.id = `${analysisId.slice(0, 8)}-F${String(i + 1).padStart(3, '0')}`;
    });

    const { score, grade } = computeSecurityScore(findings);
    return res.status(200).json({
      analysisId,
      timestamp: new Date().toISOString(),
      target: safeFileName,
      mode: 'text',
      scannedFiles: [safeFileName],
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
        analyzedAt: new Date().toISOString(),
      },
      findings,
    });
  } catch (err) {
    return next(err);
  }
});

router.post('/github', async (req, res, next) => {
  try {
    const { repoUrl = '' } = req.body || {};
    if (!String(repoUrl || '').trim()) {
      return res.status(400).json({ error: 'Please enter a public GitHub repository URL (e.g. https://github.com/owner/repo).' });
    }
    const result = await scanGitHubRepo(repoUrl);
    return res.status(200).json(result);
  } catch (err) {
    return res.status(400).json({ error: err.message || 'Could not scan GitHub repository.' });
  }
});

module.exports = router;
