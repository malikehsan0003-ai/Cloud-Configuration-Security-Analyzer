const { z } = require('zod');
const {
  validateConfigJSON,
  validateRequest,
  sanitizeSecrets,
  ValidationError,
  MAX_FILE_SIZE,
  MAX_TEXT_SCAN_LENGTH,
  schemas,
} = require('../src/middleware/validation');
const errorHandler = require('../src/middleware/errorHandler');

describe('Zod Input Validation & Middleware', () => {
  describe('validateConfigJSON', () => {
    test('rejects empty, non-string, and whitespace-only input', () => {
      expect(() => validateConfigJSON('')).toThrow(ValidationError);
      expect(() => validateConfigJSON('   ')).toThrow(ValidationError);
      expect(() => validateConfigJSON('\uFEFF   ')).toThrow(ValidationError);
      expect(() => validateConfigJSON(null)).toThrow(ValidationError);
      expect(() => validateConfigJSON(undefined)).toThrow(ValidationError);
    });

    test('strips UTF-8 BOM and parses valid configuration', () => {
      const config = validateConfigJSON('\uFEFF{"storage_buckets": []}');
      expect(config.storage_buckets).toEqual([]);
    });

    test('rejects oversized payload exceeding MAX_FILE_SIZE', () => {
      const oversized = JSON.stringify({
        storage_buckets: [{ id: 'x'.repeat(MAX_FILE_SIZE + 100) }],
      });
      expect(() => validateConfigJSON(oversized)).toThrow(/exceeds maximum size/);
    });

    test('rejects malformed JSON, arrays, primitives, and unrecognized objects', () => {
      expect(() => validateConfigJSON('{ broken json')).toThrow(ValidationError);
      expect(() => validateConfigJSON('[1,2,3]')).toThrow(ValidationError);
      expect(() => validateConfigJSON('"hello"')).toThrow(ValidationError);
      expect(() => validateConfigJSON('42')).toThrow(ValidationError);
      expect(() => validateConfigJSON('null')).toThrow(ValidationError);
      expect(() => validateConfigJSON('{"random_key": true}')).toThrow(ValidationError);
    });

    test('enforces strict Zod field types inside cloud resource schemas', () => {
      expect(() => validateConfigJSON(JSON.stringify({ storage_buckets: 'not-an-array' }))).toThrow(ValidationError);
      expect(() =>
        validateConfigJSON(JSON.stringify({ logging: { retention_days: -10 } }))
      ).toThrow(ValidationError);
      expect(() =>
        validateConfigJSON(
          JSON.stringify({
            security_groups: [{ ingress: [{ from_port: 99999 }] }],
          })
        )
      ).toThrow(ValidationError);
    });

    test('redacts nested secret properties in validated configurations', () => {
      const config = validateConfigJSON(
        JSON.stringify({
          storage_buckets: [
            {
              id: 'test',
              password: 'my-secret-pass',
              api_key: 'AKIAIOSFODNN7EXAMPLE',
              nested: { private_key: '-----BEGIN RSA-----', label: 'keep-me' },
            },
          ],
        })
      );
      expect(config.storage_buckets[0].password).toBe('[REDACTED]');
      expect(config.storage_buckets[0].api_key).toBe('[REDACTED]');
      expect(config.storage_buckets[0].nested.private_key).toBe('[REDACTED]');
      expect(config.storage_buckets[0].nested.label).toBe('keep-me');
    });
  });

  describe('Endpoint Zod Schemas', () => {
    test('textScanSchema validates content bounds, trims fileName, and rejects unknown fields', () => {
      const parsed = schemas.textScanSchema.parse({ content: 'PORT=3000', fileName: '  .env.prod  ' });
      expect(parsed).toEqual({ content: 'PORT=3000', fileName: '.env.prod' });

      const defaulted = schemas.textScanSchema.parse({ content: 'PORT=3000', fileName: '   ' });
      expect(defaulted.fileName).toBe('pasted-config');

      expect(schemas.textScanSchema.safeParse({ content: '   ' }).success).toBe(false);
      expect(
        schemas.textScanSchema.safeParse({ content: 'A'.repeat(MAX_TEXT_SCAN_LENGTH + 1) }).success
      ).toBe(false);
      expect(
        schemas.textScanSchema.safeParse({ content: 'PORT=3000', extra: true }).success
      ).toBe(false);
    });

    test('multiFileScanSchema validates 1..20 files and per-file bounds', () => {
      const valid = schemas.multiFileScanSchema.safeParse({
        files: [
          { fileName: '.env', content: 'DEBUG=true' },
          { fileName: 'Dockerfile', content: 'FROM node:20-alpine' },
        ],
      });
      expect(valid.success).toBe(true);

      expect(schemas.multiFileScanSchema.safeParse({ files: [] }).success).toBe(false);
      expect(
        schemas.multiFileScanSchema.safeParse({
          files: Array.from({ length: 21 }, (_, i) => ({ fileName: `f${i}.env`, content: 'A=1' })),
        }).success
      ).toBe(false);
    });

    test('githubScanSchema accepts repoUrl or owner+repo and rejects partial/malformed inputs', () => {
      const fromUrl = schemas.githubScanSchema.parse({
        repoUrl: 'https://github.com/octocat/Hello-World',
      });
      expect(fromUrl.repoUrl).toBe('https://github.com/octocat/Hello-World');

      const fromOwnerRepo = schemas.githubScanSchema.parse({
        owner: 'octocat',
        repo: 'Hello-World.git',
      });
      expect(fromOwnerRepo).toEqual({
        repoUrl: 'https://github.com/octocat/Hello-World',
        owner: 'octocat',
        repo: 'Hello-World',
      });

      expect(schemas.githubScanSchema.safeParse({}).success).toBe(false);
      expect(schemas.githubScanSchema.safeParse({ owner: 'octocat' }).success).toBe(false);
      expect(schemas.githubScanSchema.safeParse({ repoUrl: 'https://gitlab.com/a/b' }).success).toBe(false);
      expect(schemas.githubScanSchema.safeParse({ owner: '..', repo: 'test' }).success).toBe(false);
    });

    test('reportQuerySchema and analysesListQuerySchema coerce and validate bounds', () => {
      expect(schemas.reportQuerySchema.parse({})).toEqual({ format: 'json' });
      expect(schemas.reportQuerySchema.parse({ format: 'CSV' })).toEqual({ format: 'csv' });
      expect(schemas.reportQuerySchema.safeParse({ format: 'pdf' }).success).toBe(false);

      expect(schemas.analysesListQuerySchema.parse({})).toEqual({ limit: 50 });
      expect(schemas.analysesListQuerySchema.parse({ limit: '10' })).toEqual({ limit: 10 });
      expect(schemas.analysesListQuerySchema.safeParse({ limit: '0' }).success).toBe(false);
      expect(schemas.analysesListQuerySchema.safeParse({ limit: '100' }).success).toBe(false);
    });
  });

  describe('validateRequest & errorHandler Middleware', () => {
    test('validateRequest rejects non-object JSON body when body schema is configured', () => {
      const mw = validateRequest({ body: schemas.textScanSchema });
      let capturedErr;
      mw({ body: ['not', 'an', 'object'] }, {}, (err) => {
        capturedErr = err;
      });
      expect(capturedErr).toBeInstanceOf(ValidationError);
      expect(capturedErr.statusCode).toBe(400);
    });

    test('errorHandler formats ZodError, LIMIT_FILE_SIZE, entity.too.large, entity.parse.failed, and 500 errors', () => {
      const makeRes = () => {
        const res = {
          statusCode: 200,
          payload: null,
          status(code) {
            this.statusCode = code;
            return this;
          },
          json(data) {
            this.payload = data;
            return this;
          },
        };
        return res;
      };

      const zodResult = z.object({ name: z.string() }).safeParse({ name: 123 });
      const resZod = makeRes();
      errorHandler(zodResult.error, {}, resZod, () => {});
      expect(resZod.statusCode).toBe(400);
      expect(resZod.payload.details.issues).toBeDefined();

      const resFileLimit = makeRes();
      errorHandler({ code: 'LIMIT_FILE_SIZE' }, {}, resFileLimit, () => {});
      expect(resFileLimit.statusCode).toBe(413);

      const resEntityLimit = makeRes();
      errorHandler({ type: 'entity.too.large' }, {}, resEntityLimit, () => {});
      expect(resEntityLimit.statusCode).toBe(413);

      const resParse = makeRes();
      errorHandler({ type: 'entity.parse.failed' }, {}, resParse, () => {});
      expect(resParse.statusCode).toBe(400);

      const consoleSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
      const res500 = makeRes();
      errorHandler(new Error('Unexpected DB failure'), {}, res500, () => {});
      expect(res500.statusCode).toBe(500);
      expect(res500.payload.error).toMatch(/internal error/i);
      consoleSpy.mockRestore();
    });

    test('sanitizeSecrets handles primitives gracefully', () => {
      expect(() => sanitizeSecrets(null)).not.toThrow();
      expect(() => sanitizeSecrets('plain')).not.toThrow();
      expect(() => sanitizeSecrets(100)).not.toThrow();
    });
  });
});
