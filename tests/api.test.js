const request = require('supertest');
const path = require('path');
const app = require('../src/server');
const apiRoutes = require('../src/routes/api');

describe('Express API Integration Suite', () => {
  describe('GET /health & Security Headers', () => {
    test('returns 200 healthy status with Helmet security headers', async () => {
      const res = await request(app).get('/health');
      expect(res.status).toBe(200);
      expect(res.body.status).toBe('healthy');
      expect(res.body).toHaveProperty('uptime');
      expect(res.body).toHaveProperty('timestamp');
      expect(res.body).toHaveProperty('memory');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    });
  });

  describe('OpenAPI 3.0.3 & Swagger UI Endpoints', () => {
    test('GET /api/openapi.json serves complete OpenAPI 3.0.3 specification', async () => {
      const res = await request(app).get('/api/openapi.json');
      expect(res.status).toBe(200);
      expect(res.body.openapi).toBe('3.0.3');
      expect(res.body.paths).toHaveProperty('/health');
      expect(res.body.paths).toHaveProperty('/api/analyze');
      expect(res.body.paths).toHaveProperty('/api/scan/text');
      expect(res.body.paths).toHaveProperty('/api/scan/files');
      expect(res.body.paths).toHaveProperty('/api/scan/github');
      expect(res.body.paths).toHaveProperty('/api/report/{analysisId}');
    });

    test('GET /api-docs/ serves interactive Swagger UI HTML with CSP headers intact', async () => {
      const res = await request(app).get('/api-docs/');
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toContain('text/html');
      expect(res.text).toContain('swagger-ui');
      expect(res.headers['content-security-policy']).toBeDefined();
    });
  });

  describe('POST /api/analyze & Stored Analyses', () => {
    beforeEach(() => {
      apiRoutes.analysisStore.clear();
    });

    test('analyzes valid Cloud JSON body and retrieves via GET /api/analysis/:id and GET /api/analyses', async () => {
      const config = {
        storage_buckets: [
          {
            id: 'test-bucket',
            acl: [{ entity: 'allUsers', role: 'READER' }],
          },
        ],
      };

      const createRes = await request(app)
        .post('/api/analyze')
        .send(config)
        .set('Content-Type', 'application/json');

      expect(createRes.status).toBe(200);
      expect(createRes.body).toHaveProperty('analysisId');
      expect(createRes.body.summary.total).toBeGreaterThan(0);

      const getRes = await request(app).get(`/api/analysis/${createRes.body.analysisId}`);
      expect(getRes.status).toBe(200);
      expect(getRes.body.analysisId).toBe(createRes.body.analysisId);

      const listRes = await request(app).get('/api/analyses?limit=1');
      expect(listRes.status).toBe(200);
      expect(listRes.body).toHaveLength(1);
      expect(listRes.body[0].analysisId).toBe(createRes.body.analysisId);
    });

    test('evicts oldest entry when in-memory analysisStore exceeds 50 items', async () => {
      for (let i = 0; i < 52; i += 1) {
        apiRoutes.analysisStore.set(`id-${i}`, {
          analysisId: `id-${i}`,
          timestamp: new Date().toISOString(),
          summary: { total: 0 },
          findings: [],
        });
      }

      const res = await request(app)
        .post('/api/analyze')
        .send({ storage_buckets: [] })
        .set('Content-Type', 'application/json');

      expect(res.status).toBe(200);
      expect(apiRoutes.analysisStore.has('id-0')).toBe(false);
    });

    test('rejects malformed JSON, empty body, JSON arrays, schema type errors, and non-JSON file uploads with 400', async () => {
      const malformed = await request(app)
        .post('/api/analyze')
        .send('{ broken json }}}')
        .set('Content-Type', 'application/json');
      expect(malformed.status).toBe(400);

      const empty = await request(app)
        .post('/api/analyze')
        .send({})
        .set('Content-Type', 'application/json');
      expect(empty.status).toBe(400);

      const arrayBody = await request(app)
        .post('/api/analyze')
        .send([{ storage_buckets: [] }])
        .set('Content-Type', 'application/json');
      expect(arrayBody.status).toBe(400);

      const badTypes = await request(app)
        .post('/api/analyze')
        .send({ storage_buckets: 'invalid-type' })
        .set('Content-Type', 'application/json');
      expect(badTypes.status).toBe(400);
      expect(badTypes.body.details.issues).toBeDefined();

      const nonJsonUpload = await request(app)
        .post('/api/analyze')
        .attach('config_file', Buffer.from('plain text'), {
          filename: 'notes.txt',
          contentType: 'text/plain',
        });
      expect(nonJsonUpload.status).toBe(400);
      expect(nonJsonUpload.body.error).toMatch(/Only JSON files/);
    });

    test('analyzes risky-config.json and safe-config.json file uploads', async () => {
      const riskyRes = await request(app)
        .post('/api/analyze')
        .attach('config_file', path.join(__dirname, '..', 'samples', 'risky-config.json'));
      expect(riskyRes.status).toBe(200);
      expect(riskyRes.body.summary.bySeverity.CRITICAL).toBeGreaterThan(0);

      const safeRes = await request(app)
        .post('/api/analyze')
        .attach('config_file', path.join(__dirname, '..', 'samples', 'safe-config.json'));
      expect(safeRes.status).toBe(200);
      expect(safeRes.body.summary.bySeverity.CRITICAL).toBe(0);
      expect(safeRes.body.summary.bySeverity.HIGH).toBe(0);
    });

    test('validates query and path params on GET /api/analyses and GET /api/analysis/:id', async () => {
      const badLimit = await request(app).get('/api/analyses?limit=0');
      expect(badLimit.status).toBe(400);

      const badId = await request(app).get('/api/analysis/invalid$id!');
      expect(badId.status).toBe(400);

      const missingId = await request(app).get('/api/analysis/does-not-exist');
      expect(missingId.status).toBe(404);
    });
  });

  describe('GET /api/report/:analysisId', () => {
    let analysisId;

    beforeEach(async () => {
      const res = await request(app)
        .post('/api/analyze')
        .send({
          storage_buckets: [
            {
              id: 'report-test-bucket',
              acl: [{ entity: 'allUsers', role: 'READER' }],
            },
          ],
        })
        .set('Content-Type', 'application/json');
      analysisId = res.body.analysisId;
    });

    test('downloads JSON and CSV reports and rejects unsupported formats', async () => {
      const jsonRes = await request(app).get(`/api/report/${analysisId}?format=json`);
      expect(jsonRes.status).toBe(200);
      expect(jsonRes.headers['content-type']).toContain('json');
      expect(jsonRes.body.reportTitle).toBe('Cloud Configuration Security Analysis Report');

      const csvRes = await request(app).get(`/api/report/${analysisId}?format=csv`);
      expect(csvRes.status).toBe(200);
      expect(csvRes.headers['content-type']).toContain('csv');
      expect(csvRes.text).toContain('"Finding ID"');

      const invalidFormat = await request(app).get(`/api/report/${analysisId}?format=xml`);
      expect(invalidFormat.status).toBe(400);

      const invalidId = await request(app).get('/api/report/bad$id!');
      expect(invalidId.status).toBe(400);

      const notFound = await request(app).get('/api/report/nonexistent-id');
      expect(notFound.status).toBe(404);
    });
  });

  describe('Scanner Routes (/api/scan/*)', () => {
    test('GET /api/scan/samples returns demo presets and recommended .gitignore', async () => {
      const res = await request(app).get('/api/scan/samples');
      expect(res.status).toBe(200);
      expect(res.body.samples.length).toBeGreaterThanOrEqual(4);
      expect(res.body.recommendedGitignore).toContain('.env');
    });

    test('POST /api/scan/text scans valid input and returns 400 on invalid payloads', async () => {
      const okRes = await request(app)
        .post('/api/scan/text')
        .send({ fileName: '.env', content: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDEBUG=true' });
      expect(okRes.status).toBe(200);
      expect(okRes.body.mode).toBe('text');
      expect(okRes.body.score).toBeLessThan(100);
      expect(okRes.body.findings[0].evidence).toContain('****');

      const emptyRes = await request(app).post('/api/scan/text').send({ content: '   ' });
      expect(emptyRes.status).toBe(400);

      const typeMismatch = await request(app).post('/api/scan/text').send({ content: 12345 });
      expect(typeMismatch.status).toBe(400);
    });

    test('POST /api/scan/files scans multi-file batches and validates array bounds', async () => {
      const batchRes = await request(app)
        .post('/api/scan/files')
        .send({
          files: [
            { fileName: '.env', content: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE' },
            { fileName: 'Dockerfile', content: 'FROM node:latest\nUSER root' },
          ],
        });
      expect(batchRes.status).toBe(200);
      expect(batchRes.body.mode).toBe('files');
      expect(batchRes.body.scannedFiles).toEqual(['.env', 'Dockerfile']);
      expect(batchRes.body.summary.total).toBeGreaterThanOrEqual(3);

      const emptyBatch = await request(app).post('/api/scan/files').send({ files: [] });
      expect(emptyBatch.status).toBe(400);
    });

    test('POST /api/scan/github supports repoUrl and owner+repo with mocked fetch, and returns 400 on errors', async () => {
      const fetchSpy = jest.spyOn(global, 'fetch').mockImplementation(async (url) => {
        if (url === 'https://ungh.cc/repos/octocat/demo') {
          return { ok: true, text: async () => JSON.stringify({ repo: { defaultBranch: 'main' } }) };
        }
        if (url === 'https://raw.githubusercontent.com/octocat/demo/main/.gitignore') {
          return { ok: true, text: async () => '.env\nnode_modules/\n' };
        }
        if (url === 'https://raw.githubusercontent.com/octocat/demo/main/package.json') {
          return { ok: true, text: async () => '{"name":"demo"}' };
        }
        return { ok: false, status: 404 };
      });

      const byOwnerRepo = await request(app)
        .post('/api/scan/github')
        .send({ owner: 'octocat', repo: 'demo' });
      expect(byOwnerRepo.status).toBe(200);
      expect(byOwnerRepo.body.score).toBe(100);
      expect(byOwnerRepo.body.grade).toBe('A+');

      const badUrl = await request(app)
        .post('/api/scan/github')
        .send({ repoUrl: 'https://notgithub.example.com/foo/bar' });
      expect(badUrl.status).toBe(400);

      const emptyBody = await request(app).post('/api/scan/github').send({});
      expect(emptyBody.status).toBe(400);

      fetchSpy.mockResolvedValue({ ok: false, status: 404 });
      const missingRepo = await request(app)
        .post('/api/scan/github')
        .send({ repoUrl: 'https://github.com/octocat/empty-repo' });
      expect(missingRepo.status).toBe(400);
      expect(missingRepo.body.error).toMatch(/No scannable public config files/);

      fetchSpy.mockRestore();
    });
  });

  describe('404 & SPA Fallback Routing', () => {
    test('returns 404 JSON for unknown /api/* routes and serves SPA HTML for frontend paths', async () => {
      const api404 = await request(app).get('/api/v99/unknown');
      expect(api404.status).toBe(404);
      expect(api404.body.error).toContain('API endpoint not found');

      const spaRes = await request(app).get('/dashboard');
      expect(spaRes.status).toBe(200);
      expect(spaRes.headers['content-type']).toContain('text/html');
    });
  });
});
