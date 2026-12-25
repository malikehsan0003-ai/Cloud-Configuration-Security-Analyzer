const request = require('supertest');
const app = require('../src/server');
const { scanSecrets, maskSecret } = require('../src/analyzer/scanners/secretScanner');
const { scanDockerfile } = require('../src/analyzer/scanners/dockerfileScanner');
const { scanYamlOrCode } = require('../src/analyzer/scanners/yamlCloudScanner');
const { computeSecurityScore } = require('../src/analyzer/scanners/scoreCalculator');
const { parseRepoInput } = require('../src/services/githubScanner');

describe('CloudGuard Upgraded Security Scanners', () => {
  test('maskSecret safely masks raw secrets', () => {
    expect(maskSecret('AKIAIOSFODNN7EXAMPLE')).toBe('AKIA************MPLE');
    expect(maskSecret('short')).toBe('****');
  });

  test('scanSecrets detects AWS, Gemini, Mongo URI, and skips placeholders', () => {
    const sample = [
      'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      'GEMINI_API_KEY=AIzaSyDummySampleKeyForTestingPurposes12345',
      'MONGO_URI=mongodb+srv://admin:Pass1234@cluster0.example.mongodb.net/app',
      'API_KEY=your_api_key_here',
    ].join('\n');

    const findings = scanSecrets(sample, '.env');
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('SEC-AWS-KEY');
    expect(ruleIds).toContain('SEC-GEMINI-KEY');
    expect(ruleIds).toContain('SEC-MONGO-URI');
    expect(findings.every((f) => !f.evidence.includes('SuperSecret'))).toBe(true);
  });

  test('scanDockerfile flags root user, :latest tag, and missing HEALTHCHECK', () => {
    const df = 'FROM node:latest\nWORKDIR /app\nUSER root\nRUN curl -fsSL https://x.io/i.sh | bash\nCMD ["node","s.js"]';
    const findings = scanDockerfile(df, 'Dockerfile');
    const ids = findings.map((f) => f.ruleId);
    expect(ids).toContain('DKR-UNPINNED-BASE');
    expect(ids).toContain('DKR-ROOT-USER');
    expect(ids).toContain('DKR-PIPE-SHELL');
    expect(ids).toContain('DKR-NO-HEALTHCHECK');
  });

  test('scanYamlOrCode flags open CIDR, wildcard IAM, and hostNetwork', () => {
    const yaml = 'hostNetwork: true\nAction: "*"\ncidr: 0.0.0.0/0\n';
    const findings = scanYamlOrCode(yaml, 'deploy.yaml');
    const ids = findings.map((f) => f.ruleId);
    expect(ids).toContain('K8S-HOST-NETWORK');
    expect(ids).toContain('IAC-WILDCARD-IAM');
    expect(ids).toContain('IAC-OPEN-CIDR');
  });

  test('computeSecurityScore returns 100 A+ when clean and drops for criticals', () => {
    expect(computeSecurityScore([])).toEqual({ score: 100, grade: 'A+' });
    const bad = computeSecurityScore([{ severity: 'CRITICAL' }, { severity: 'CRITICAL' }, { severity: 'HIGH' }]);
    expect(bad.score).toBe(36);
    expect(bad.grade).toBe('F');
  });

  test('parseRepoInput parses full URLs and owner/repo shorthand', () => {
    expect(parseRepoInput('https://github.com/malikehsan0003-ai/AI-Resume-Analyzer')).toEqual({
      owner: 'malikehsan0003-ai',
      repo: 'AI-Resume-Analyzer',
    });
    expect(parseRepoInput('owner/repo.git')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseRepoInput('not-a-valid-url')).toBeNull();
  });

  test('GET /api/scan/samples returns demo presets', async () => {
    const res = await request(app).get('/api/scan/samples');
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.samples)).toBe(true);
    expect(res.body.samples.length).toBeGreaterThanOrEqual(3);
  });

  test('POST /api/scan/text detects leaked secrets and returns score + grade', async () => {
    const res = await request(app)
      .post('/api/scan/text')
      .send({ fileName: '.env', content: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDEBUG=true' });
    expect(res.status).toBe(200);
    expect(res.body.score).toBeLessThan(100);
    expect(res.body.summary.bySeverity.CRITICAL).toBeGreaterThanOrEqual(1);
    expect(res.body.findings[0].evidence).toContain('****');
  });
});
