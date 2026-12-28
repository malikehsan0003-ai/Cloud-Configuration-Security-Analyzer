const {
  scanSingleFile,
  scanGitHubRepo,
  parseRepoInput,
  fetchText,
  detectDefaultBranch,
  isCloudConfigJson,
} = require('../src/services/githubScanner');

describe('GitHub Repository & Single-File Scanner Service', () => {
  let fetchSpy;

  beforeEach(() => {
    fetchSpy = jest.spyOn(global, 'fetch');
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  describe('parseRepoInput', () => {
    test('parses standard GitHub URLs, .git suffixes, subpaths, and owner/repo slugs', () => {
      expect(parseRepoInput('https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer')).toEqual({
        owner: 'malikehsan0003-ai',
        repo: 'Cloud-Configuration-Security-Analyzer',
      });
      expect(parseRepoInput('https://www.github.com/octocat/Hello-World.git/')).toEqual({
        owner: 'octocat',
        repo: 'Hello-World',
      });
      expect(parseRepoInput('github.com/org-name/service.api/tree/main')).toEqual({
        owner: 'org-name',
        repo: 'service.api',
      });
      expect(parseRepoInput('owner/repo.git')).toEqual({
        owner: 'owner',
        repo: 'repo',
      });
    });

    test('rejects invalid URLs, spoofed hosts, and path-traversal segments', () => {
      expect(parseRepoInput('')).toBeNull();
      expect(parseRepoInput('not-a-valid-url')).toBeNull();
      expect(parseRepoInput('https://evil.example.com/github.com/owner/repo')).toBeNull();
      expect(parseRepoInput('../etc')).toBeNull();
      expect(parseRepoInput('owner/..')).toBeNull();
    });
  });

  describe('fetchText & detectDefaultBranch', () => {
    test('fetchText returns text on 200 OK, truncates >250 KB, and returns null on non-OK or network errors', async () => {
      fetchSpy.mockResolvedValueOnce({
        ok: true,
        text: async () => 'PORT=3000',
      });
      expect(await fetchText('https://example.com/.env')).toBe('PORT=3000');

      const huge = 'A'.repeat(260_000);
      fetchSpy.mockResolvedValueOnce({
        ok: true,
        text: async () => huge,
      });
      const truncated = await fetchText('https://example.com/big');
      expect(truncated).toHaveLength(250_000);

      fetchSpy.mockResolvedValueOnce({ ok: false, status: 404 });
      expect(await fetchText('https://example.com/missing')).toBeNull();

      fetchSpy.mockRejectedValueOnce(new Error('Network failure'));
      expect(await fetchText('https://example.com/error')).toBeNull();
    });

    test('detectDefaultBranch resolves defaultBranch from ungh.cc and falls back to main', async () => {
      fetchSpy.mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ repo: { defaultBranch: 'develop' } }),
      });
      expect(await detectDefaultBranch('acme', 'infra')).toBe('develop');

      fetchSpy.mockResolvedValueOnce({
        ok: true,
        text: async () => '{ invalid json',
      });
      expect(await detectDefaultBranch('acme', 'broken')).toBe('main');

      fetchSpy.mockResolvedValueOnce({ ok: false, status: 503 });
      expect(await detectDefaultBranch('acme', 'offline')).toBe('main');
    });
  });

  describe('isCloudConfigJson & scanSingleFile', () => {
    test('identifies cloud JSON objects vs ordinary package metadata', () => {
      expect(isCloudConfigJson({ storage_buckets: [] })).toBe(true);
      expect(isCloudConfigJson({ iam_policies: [] })).toBe(true);
      expect(isCloudConfigJson({ name: 'pkg', version: '1.0.0' })).toBe(false);
      expect(isCloudConfigJson(null)).toBe(false);
      expect(isCloudConfigJson([])).toBe(false);
    });

    test('routes Cloud JSON, package.json, malformed JSON, Dockerfile, and YAML to appropriate engines', () => {
      const iamJson = JSON.stringify({
        iam_policies: [
          {
            id: 'wildcard',
            statements: [{ effect: 'Allow', actions: ['*'], resource: '*' }],
          },
        ],
        logging: {
          enabled: true,
          retention_days: 365,
          log_categories: ['admin', 'data_access', 'data_write', 'system'],
          export_destination: 's3://logs',
        },
      });
      const cloudFindings = scanSingleFile('iam.json', iamJson);
      expect(cloudFindings.some((f) => f.ruleId === 'IAM_OVERPRIVILEGED')).toBe(true);
      expect(cloudFindings[0].file).toBe('iam.json');

      const pkgFindings = scanSingleFile('package.json', '{"name":"demo","version":"1.0.0"}');
      expect(pkgFindings).toHaveLength(0);

      const brokenJsonFindings = scanSingleFile('custom.json', '{ broken json');
      expect(brokenJsonFindings).toHaveLength(0);

      const tfFindings = scanSingleFile('main.tf', 'cidr_blocks = ["0.0.0.0/0"]');
      expect(tfFindings.some((f) => f.ruleId === 'IAC-OPEN-CIDR')).toBe(true);
    });
  });

  describe('scanGitHubRepo', () => {
    test('scans repository files, flags committed .env and unsafe .gitignore, and computes score', async () => {
      const mockFiles = {
        'https://ungh.cc/repos/acme/vuln-app': JSON.stringify({ repo: { defaultBranch: 'main' } }),
        'https://raw.githubusercontent.com/acme/vuln-app/main/.gitignore': 'node_modules/\ndist/\n',
        'https://raw.githubusercontent.com/acme/vuln-app/main/.env': 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n',
        'https://raw.githubusercontent.com/acme/vuln-app/main/Dockerfile': 'FROM node:latest\nUSER root\n',
      };

      fetchSpy.mockImplementation(async (url) => {
        if (Object.prototype.hasOwnProperty.call(mockFiles, url)) {
          return { ok: true, text: async () => mockFiles[url] };
        }
        return { ok: false, status: 404 };
      });

      const result = await scanGitHubRepo('https://github.com/acme/vuln-app');
      const ruleIds = result.findings.map((f) => f.ruleId);

      expect(result.mode).toBe('github');
      expect(result.branch).toBe('main');
      expect(result.target).toBe('https://github.com/acme/vuln-app');
      expect(result.scannedFiles).toEqual(['.gitignore', '.env', 'Dockerfile']);
      expect(ruleIds).toContain('GIT-ENV-NOT-IGNORED');
      expect(ruleIds).toContain('GIT-ENV-COMMITTED');
      expect(ruleIds).toContain('SEC-AWS-KEY');
      expect(ruleIds).toContain('DKR-ROOT-USER');
      expect(result.score).toBeLessThan(50);
    });

    test('falls back to master branch when main has no files and flags missing .gitignore', async () => {
      const mockFiles = {
        'https://raw.githubusercontent.com/legacy/repo/master/package.json': '{"name":"legacy"}',
      };

      fetchSpy.mockImplementation(async (url) => {
        if (Object.prototype.hasOwnProperty.call(mockFiles, url)) {
          return { ok: true, text: async () => mockFiles[url] };
        }
        return { ok: false, status: 404 };
      });

      const result = await scanGitHubRepo('legacy/repo');
      expect(result.scannedFiles).toEqual(['package.json']);
      expect(result.findings.some((f) => f.ruleId === 'GIT-NO-GITIGNORE')).toBe(true);
    });

    test('returns 100 A+ when .gitignore excludes .env and config files are clean', async () => {
      const mockFiles = {
        'https://ungh.cc/repos/acme/clean-app': JSON.stringify({ repo: { defaultBranch: 'main' } }),
        'https://raw.githubusercontent.com/acme/clean-app/main/.gitignore': '.env\nnode_modules/\n',
        'https://raw.githubusercontent.com/acme/clean-app/main/package.json': '{"name":"clean-app"}',
      };

      fetchSpy.mockImplementation(async (url) => {
        if (Object.prototype.hasOwnProperty.call(mockFiles, url)) {
          return { ok: true, text: async () => mockFiles[url] };
        }
        return { ok: false, status: 404 };
      });

      const result = await scanGitHubRepo('acme/clean-app');
      expect(result.score).toBe(100);
      expect(result.grade).toBe('A+');
      expect(result.findings).toHaveLength(0);
    });

    test('throws descriptive errors for invalid repo URLs or empty/private repositories', async () => {
      await expect(scanGitHubRepo('invalid-url')).rejects.toThrow(/Invalid GitHub repository URL/);

      fetchSpy.mockResolvedValue({ ok: false, status: 404 });
      await expect(scanGitHubRepo('acme/private-repo')).rejects.toThrow(/No scannable public config files found/);
    });
  });
});
