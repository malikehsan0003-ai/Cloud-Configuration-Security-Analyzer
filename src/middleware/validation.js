const { z } = require('zod');

const MAX_FILE_SIZE = 5 * 1024 * 1024;
const MAX_TEXT_SCAN_LENGTH = 350_000;
const MAX_BATCH_FILES = 20;

const KNOWN_RESOURCE_KEYS = [
  'storage_buckets',
  'iam_policies',
  'virtual_machines',
  'compute_instances',
  'security_groups',
  'firewall_rules',
  'databases',
  'db_instances',
  'logging',
  'audit_logging',
  'cloud_audit',
];

class ValidationError extends Error {
  constructor(message, details = {}, statusCode = 400) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = statusCode;
    this.details = details;
  }
}

function formatZodIssues(zodError) {
  return (zodError.issues || []).map((issue) => ({
    path: issue.path.length > 0 ? issue.path.join('.') : 'root',
    message: issue.message,
    code: issue.code,
  }));
}

function toValidationError(zodError, fallbackMessage = 'Request validation failed.') {
  const issues = formatZodIssues(zodError);
  const primaryMessage = issues[0]?.message || fallbackMessage;
  return new ValidationError(primaryMessage, { issues });
}

// ── Cloud JSON Resource Schemas ──────────────────────────────────────────

const aclEntrySchema = z
  .object({
    entity: z.string().optional(),
    member: z.string().optional(),
    role: z.string().optional(),
  })
  .passthrough();

const encryptionObjectSchema = z
  .object({
    type: z.string().optional(),
    enabled: z.boolean().optional(),
    kms_key_id: z.string().optional(),
  })
  .passthrough();

const storageBucketSchema = z
  .object({
    id: z.string().min(1).max(256).optional(),
    name: z.string().min(1).max(256).optional(),
    region: z.string().max(128).optional(),
    acl: z.array(aclEntrySchema).optional(),
    access_control: z.array(aclEntrySchema).optional(),
    public_access_prevention: z.union([z.boolean(), z.string()]).optional(),
    versioning: z.boolean().optional(),
    encryption: z.union([z.string(), encryptionObjectSchema]).optional(),
    default_encryption: z.union([z.string(), encryptionObjectSchema]).optional(),
  })
  .passthrough();

const iamStatementSchema = z
  .object({
    effect: z.string().optional(),
    actions: z.array(z.string()).optional(),
    permissions: z.array(z.string()).optional(),
    resource: z.union([z.string(), z.array(z.string())]).optional(),
    resources: z.union([z.string(), z.array(z.string())]).optional(),
    condition: z.record(z.unknown()).optional(),
    conditions: z.record(z.unknown()).optional(),
  })
  .passthrough();

const iamPrincipalSchema = z.union([
  z.string(),
  z.object({ name: z.string().optional() }).passthrough(),
]);

const iamPolicySchema = z
  .object({
    id: z.string().min(1).max(256).optional(),
    name: z.string().min(1).max(256).optional(),
    policy_name: z.string().min(1).max(256).optional(),
    attached_to: z.array(iamPrincipalSchema).optional(),
    principals: z.array(iamPrincipalSchema).optional(),
    statements: z.array(iamStatementSchema).optional(),
    rules: z.array(iamStatementSchema).optional(),
    bindings: z.array(iamStatementSchema).optional(),
  })
  .passthrough();

const diskSchema = z
  .object({
    id: z.string().optional(),
    name: z.string().optional(),
    device_name: z.string().optional(),
    size_gb: z.number().nonnegative().optional(),
    encrypted: z.boolean().optional(),
    encryption: z.union([z.string(), encryptionObjectSchema]).optional(),
    kms_key_id: z.string().optional(),
  })
  .passthrough();

const vmSchema = z
  .object({
    id: z.string().optional(),
    name: z.string().optional(),
    instance_id: z.string().optional(),
    public_ip: z.string().nullable().optional(),
    is_bastion: z.boolean().optional(),
    is_load_balancer: z.boolean().optional(),
    disks: z.array(diskSchema).optional(),
    block_devices: z.array(diskSchema).optional(),
  })
  .passthrough();

const networkRuleSchema = z
  .object({
    direction: z.string().optional(),
    protocol: z.union([z.string(), z.number()]).transform(String).optional(),
    from_port: z.number().int().min(0).max(65535).optional(),
    to_port: z.number().int().min(0).max(65535).optional(),
    port: z.number().int().min(0).max(65535).optional(),
    port_range: z
      .object({
        from: z.number().int().min(0).max(65535).optional(),
        to: z.number().int().min(0).max(65535).optional(),
      })
      .optional(),
    cidr: z.union([z.string(), z.array(z.string())]).optional(),
    source: z.union([z.string(), z.array(z.string())]).optional(),
    destination: z.union([z.string(), z.array(z.string())]).optional(),
    cidr_blocks: z.union([z.string(), z.array(z.string())]).optional(),
    source_range: z.union([z.string(), z.array(z.string())]).optional(),
  })
  .passthrough();

const securityGroupSchema = z
  .object({
    id: z.string().optional(),
    name: z.string().optional(),
    group_name: z.string().optional(),
    description: z.string().optional(),
    ingress: z.array(networkRuleSchema).optional(),
    inbound_rules: z.array(networkRuleSchema).optional(),
    egress: z.array(networkRuleSchema).optional(),
    outbound_rules: z.array(networkRuleSchema).optional(),
    rules: z.array(networkRuleSchema).optional(),
  })
  .passthrough();

const databaseSchema = z
  .object({
    id: z.string().optional(),
    name: z.string().optional(),
    identifier: z.string().optional(),
    encrypted: z.boolean().optional(),
    storage_encrypted: z.boolean().optional(),
    encryption: z.union([z.string(), encryptionObjectSchema]).optional(),
    ssl_enforcement: z.boolean().optional(),
    require_ssl: z.boolean().optional(),
  })
  .passthrough();

const loggingServiceConfigSchema = z
  .object({
    service: z.string().optional(),
    name: z.string().optional(),
    enabled: z.boolean().optional(),
  })
  .passthrough();

const loggingSchema = z
  .object({
    id: z.string().optional(),
    enabled: z.boolean().optional(),
    retention_days: z.number().int().min(0).optional(),
    retention_period: z.number().int().min(0).optional(),
    log_categories: z.array(z.string()).optional(),
    categories: z.array(z.string()).optional(),
    export_destination: z.string().nullable().optional(),
    sink: z.string().nullable().optional(),
    siem_integration: z.union([z.boolean(), z.string(), z.record(z.unknown())]).nullable().optional(),
    configs: z.array(loggingServiceConfigSchema).optional(),
    services: z.array(loggingServiceConfigSchema).optional(),
  })
  .passthrough();

const cloudConfigSchema = z
  .object({
    metadata: z.record(z.unknown()).optional(),
    storage_buckets: z.array(storageBucketSchema).max(500).optional(),
    iam_policies: z.array(iamPolicySchema).max(500).optional(),
    virtual_machines: z.array(vmSchema).max(500).optional(),
    compute_instances: z.array(vmSchema).max(500).optional(),
    security_groups: z.array(securityGroupSchema).max(500).optional(),
    firewall_rules: z.array(securityGroupSchema).max(500).optional(),
    databases: z.array(databaseSchema).max(500).optional(),
    db_instances: z.array(databaseSchema).max(500).optional(),
    logging: loggingSchema.optional(),
    audit_logging: loggingSchema.optional(),
    cloud_audit: loggingSchema.optional(),
  })
  .passthrough()
  .superRefine((val, ctx) => {
    const hasResources = KNOWN_RESOURCE_KEYS.some((key) => val[key] !== undefined);
    if (!hasResources) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Configuration does not contain any recognized resource types.',
      });
    }
  });

// ── Endpoint Request Schemas (Zod) ───────────────────────────────────────

const textScanSchema = z
  .object({
    content: z
      .string({
        required_error: 'Please paste configuration, .env, Dockerfile, YAML, or JSON content to scan.',
        invalid_type_error: 'Configuration content must be a string.',
      })
      .max(MAX_TEXT_SCAN_LENGTH, `Input is too large (max ${MAX_TEXT_SCAN_LENGTH / 1000} KB).`)
      .refine((s) => s.trim().length > 0, {
        message: 'Please paste configuration, .env, Dockerfile, YAML, or JSON content to scan.',
      }),
    fileName: z
      .string({ invalid_type_error: 'fileName must be a string.' })
      .trim()
      .max(120, 'fileName cannot exceed 120 characters.')
      .optional()
      .default('config.env')
      .transform((val) => (val ? val.slice(0, 80) : 'pasted-config')),
  })
  .strict();

const multiFileItemSchema = z
  .object({
    fileName: z
      .string({
        required_error: 'Each file must include a fileName.',
        invalid_type_error: 'fileName must be a string.',
      })
      .trim()
      .min(1, 'fileName cannot be empty.')
      .max(120, 'fileName cannot exceed 120 characters.'),
    content: z
      .string({
        required_error: 'Each file must include content.',
        invalid_type_error: 'File content must be a string.',
      })
      .max(MAX_TEXT_SCAN_LENGTH, `Individual file content exceeds maximum size of ${MAX_TEXT_SCAN_LENGTH / 1000} KB.`)
      .refine((s) => s.trim().length > 0, {
        message: 'File content cannot be empty.',
      }),
  })
  .strict();

const multiFileScanSchema = z
  .object({
    files: z
      .array(multiFileItemSchema, {
        required_error: 'Please provide a "files" array containing at least one file to scan.',
        invalid_type_error: '"files" must be an array of { fileName, content } objects.',
      })
      .min(1, 'At least one file is required.')
      .max(MAX_BATCH_FILES, `Cannot scan more than ${MAX_BATCH_FILES} files in a single request.`),
  })
  .strict();

const GITHUB_NAME_RE = /^(?!\.\.?$)[a-zA-Z0-9_.-]+$/;
const GITHUB_URL_OR_SLUG_RE =
  /^(?:https?:\/\/(?:www\.)?github\.com\/)?([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(?:\.git)?\/?$/i;

const githubScanSchema = z
  .object({
    repoUrl: z
      .string({ invalid_type_error: 'repoUrl must be a string.' })
      .trim()
      .max(300, 'Repository URL cannot exceed 300 characters.')
      .optional(),
    owner: z
      .string({ invalid_type_error: 'owner must be a string.' })
      .trim()
      .max(100, 'Repository owner cannot exceed 100 characters.')
      .regex(GITHUB_NAME_RE, 'Invalid GitHub owner name.')
      .optional(),
    repo: z
      .string({ invalid_type_error: 'repo must be a string.' })
      .trim()
      .max(100, 'Repository name cannot exceed 100 characters.')
      .regex(GITHUB_NAME_RE, 'Invalid GitHub repository name.')
      .optional(),
  })
  .strict()
  .superRefine((data, ctx) => {
    const hasRepoUrl = Boolean(data.repoUrl && data.repoUrl.length > 0);
    const hasOwnerAndRepo = Boolean(data.owner && data.repo);

    if (!hasRepoUrl && !hasOwnerAndRepo) {
      if ((data.owner && !data.repo) || (!data.owner && data.repo)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: data.owner ? ['repo'] : ['owner'],
          message: 'Both "owner" and "repo" are required when "repoUrl" is omitted.',
        });
        return;
      }
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['repoUrl'],
        message: 'Please enter a public GitHub repository URL (e.g. https://github.com/owner/repo).',
      });
      return;
    }

    if (hasRepoUrl) {
      const cleaned = data.repoUrl.replace(/\/+$/, '').replace(/\.git$/i, '');
      const match = cleaned.match(GITHUB_URL_OR_SLUG_RE);
      if (!match || !GITHUB_NAME_RE.test(match[1]) || !GITHUB_NAME_RE.test(match[2])) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['repoUrl'],
          message: 'Invalid GitHub repository URL. Example: https://github.com/owner/repo',
        });
      }
    }
  })
  .transform((data) => {
    if (data.repoUrl && data.repoUrl.length > 0) {
      return { repoUrl: data.repoUrl };
    }
    const cleanRepo = data.repo.replace(/\.git$/i, '');
    return {
      repoUrl: `https://github.com/${data.owner}/${cleanRepo}`,
      owner: data.owner,
      repo: cleanRepo,
    };
  });

const analysisIdParamSchema = z.object({
  id: z
    .string({ required_error: 'Analysis ID is required.' })
    .trim()
    .min(1, 'Analysis ID cannot be empty.')
    .max(64, 'Analysis ID cannot exceed 64 characters.')
    .regex(/^[a-zA-Z0-9-]+$/, 'Invalid analysis ID format.'),
});

const reportParamSchema = z.object({
  analysisId: z
    .string({ required_error: 'Analysis ID is required.' })
    .trim()
    .min(1, 'Analysis ID cannot be empty.')
    .max(64, 'Analysis ID cannot exceed 64 characters.')
    .regex(/^[a-zA-Z0-9-]+$/, 'Invalid analysis ID format.'),
});

const reportQuerySchema = z
  .object({
    format: z.preprocess(
      (val) => (typeof val === 'string' ? val.trim().toLowerCase() : val),
      z
        .enum(['json', 'csv'], {
          errorMap: () => ({ message: 'Invalid report format. Supported formats are "json" and "csv".' }),
        })
        .default('json')
    ),
  })
  .strict();

const analysesListQuerySchema = z
  .object({
    limit: z.preprocess(
      (val) => (val === undefined || val === '' ? undefined : Number(val)),
      z
        .number({ invalid_type_error: 'limit must be an integer between 1 and 50.' })
        .int('limit must be an integer.')
        .min(1, 'limit must be at least 1.')
        .max(50, 'limit cannot exceed 50.')
        .default(50)
    ),
  })
  .strict();

// ── Express Middleware Factory ───────────────────────────────────────────

function validateRequest(schemas = {}) {
  return (req, _res, next) => {
    try {
      req.validated = {};

      if (schemas.params) {
        const parsedParams = schemas.params.safeParse(req.params || {});
        if (!parsedParams.success) {
          throw toValidationError(parsedParams.error, 'Invalid URL path parameters.');
        }
        req.params = parsedParams.data;
        req.validated.params = parsedParams.data;
      }

      if (schemas.query) {
        const parsedQuery = schemas.query.safeParse(req.query || {});
        if (!parsedQuery.success) {
          throw toValidationError(parsedQuery.error, 'Invalid query parameters.');
        }
        req.query = parsedQuery.data;
        req.validated.query = parsedQuery.data;
      }

      if (schemas.body) {
        if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
          throw new ValidationError('Request body must be a valid JSON object.', {
            issues: [{ path: 'root', message: 'Expected JSON object body.', code: 'invalid_type' }],
          });
        }
        const parsedBody = schemas.body.safeParse(req.body);
        if (!parsedBody.success) {
          throw toValidationError(parsedBody.error, 'Invalid request body.');
        }
        req.body = parsedBody.data;
        req.validated.body = parsedBody.data;
      }

      return next();
    } catch (err) {
      return next(err);
    }
  };
}

// ── Cloud Config Raw JSON Validator & Secret Sanitizer ───────────────────

function validateConfigJSON(raw) {
  if (!raw || typeof raw !== 'string') {
    throw new ValidationError('No configuration data provided.');
  }

  // Strip UTF-8 BOM (Byte Order Mark) if present (common in Windows files)
  const trimmed = raw.replace(/^\uFEFF/, '').trim();

  if (!trimmed) {
    throw new ValidationError('Configuration file is empty.');
  }

  if (Buffer.byteLength(trimmed, 'utf8') > MAX_FILE_SIZE) {
    throw new ValidationError(`Configuration file exceeds maximum size of ${MAX_FILE_SIZE / 1024 / 1024} MB.`);
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new ValidationError(
      'Invalid JSON format. Please ensure the file contains valid JSON.',
      { detail: `Parse error near position ${err.message.match(/position (\d+)/)?.[1] || 'unknown'}.` }
    );
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ValidationError('Configuration must be a JSON object (not an array or primitive value).');
  }

  const hasResources = KNOWN_RESOURCE_KEYS.some((key) => parsed[key] !== undefined);
  if (!hasResources) {
    throw new ValidationError(
      'Configuration does not contain any recognized resource types.',
      { expectedKeys: KNOWN_RESOURCE_KEYS }
    );
  }

  const result = cloudConfigSchema.safeParse(parsed);
  if (!result.success) {
    throw toValidationError(result.error, 'Invalid cloud configuration schema.');
  }

  const validatedConfig = result.data;
  sanitizeSecrets(validatedConfig);

  return validatedConfig;
}

function sanitizeSecrets(obj, path = '') {
  if (!obj || typeof obj !== 'object') return;

  const sensitivePatterns = /^(password|secret|token|api_key|private_key|access_key_secret|credentials?)$/i;

  for (const key of Object.keys(obj)) {
    if (sensitivePatterns.test(key) && typeof obj[key] === 'string' && obj[key].length > 0) {
      obj[key] = '[REDACTED]';
    } else if (typeof obj[key] === 'object') {
      sanitizeSecrets(obj[key], `${path}.${key}`);
    }
  }
}

module.exports = {
  validateConfigJSON,
  validateRequest,
  sanitizeSecrets,
  formatZodIssues,
  toValidationError,
  ValidationError,
  MAX_FILE_SIZE,
  MAX_TEXT_SCAN_LENGTH,
  MAX_BATCH_FILES,
  KNOWN_RESOURCE_KEYS,
  schemas: {
    cloudConfigSchema,
    textScanSchema,
    multiFileScanSchema,
    githubScanSchema,
    analysisIdParamSchema,
    reportParamSchema,
    reportQuerySchema,
    analysesListQuerySchema,
  },
};
