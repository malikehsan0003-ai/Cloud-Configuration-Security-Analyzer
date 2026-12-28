const openApiSpec = {
  openapi: '3.0.3',
  info: {
    title: 'CloudGuard — Cloud Configuration & DevSecOps Security Analyzer API',
    version: '1.0.0',
    description:
      'Production-grade DevSecOps API for auditing cloud JSON infrastructure configurations, `.env` secrets, `Dockerfile` / `docker-compose.yml` containers, Kubernetes / Terraform IaC manifests, and public GitHub repositories. All scanning runs 100% in-memory with automatic secret masking and strict Zod schema validation.',
    contact: {
      name: 'CloudGuard Maintainers',
      url: 'https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer',
    },
    license: {
      name: 'MIT',
      url: 'https://opensource.org/licenses/MIT',
    },
  },
  servers: [
    {
      url: 'http://localhost:3000',
      description: 'Local Development / Docker Container',
    },
    {
      url: 'https://cloudguard-security-scanner.onrender.com',
      description: 'Live Cloud Deployment',
    },
  ],
  tags: [
    { name: 'Health', description: 'Service liveness, uptime, and runtime memory telemetry' },
    { name: 'Cloud Config Analysis', description: 'Structured Cloud JSON configuration auditing (Storage, IAM, Network, Encryption, Logging)' },
    { name: 'Multi-Engine Scanners', description: 'Leaked secret, Dockerfile, Docker Compose, YAML/Kubernetes/Terraform, and GitHub repository scanners' },
    { name: 'Reports', description: 'Downloadable JSON and CSV security audit reports' },
    { name: 'Documentation', description: 'OpenAPI 3.0.3 machine-readable specification and Swagger UI' },
  ],
  components: {
    headers: {
      'Content-Security-Policy': {
        description: 'Helmet Content-Security-Policy header restricting script, style, and connect origins.',
        schema: { type: 'string' },
      },
      'X-Content-Type-Options': {
        description: 'Prevents MIME-sniffing (`nosniff`).',
        schema: { type: 'string', example: 'nosniff' },
      },
      'RateLimit-Limit': {
        description: 'Maximum requests permitted in the active 15-minute window.',
        schema: { type: 'integer', example: 100 },
      },
      'RateLimit-Remaining': {
        description: 'Remaining requests permitted in the active 15-minute window.',
        schema: { type: 'integer', example: 99 },
      },
    },
    schemas: {
      HealthResponse: {
        type: 'object',
        required: ['status', 'uptime', 'timestamp', 'version', 'memory'],
        properties: {
          status: { type: 'string', enum: ['healthy'], example: 'healthy' },
          uptime: { type: 'integer', description: 'Process uptime in seconds', example: 142 },
          timestamp: { type: 'string', format: 'date-time' },
          version: { type: 'string', example: '1.0.0' },
          memory: {
            type: 'object',
            required: ['heapUsedMB', 'heapTotalMB', 'rssMB'],
            properties: {
              heapUsedMB: { type: 'number', example: 18.42 },
              heapTotalMB: { type: 'number', example: 24.5 },
              rssMB: { type: 'number', example: 48.12 },
            },
          },
        },
      },
      CloudConfigInput: {
        type: 'object',
        description: 'Cloud infrastructure configuration containing at least one recognized resource section.',
        properties: {
          metadata: { type: 'object', additionalProperties: true },
          storage_buckets: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string', example: 'acme-public-assets' },
                name: { type: 'string', example: 'acme-public-assets' },
                region: { type: 'string', example: 'us-east-1' },
                acl: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      entity: { type: 'string', example: 'allUsers' },
                      member: { type: 'string' },
                      role: { type: 'string', example: 'READER' },
                    },
                  },
                },
                public_access_prevention: {
                  oneOf: [{ type: 'boolean' }, { type: 'string' }],
                  example: false,
                },
                versioning: { type: 'boolean', example: false },
                encryption: {
                  oneOf: [
                    { type: 'string', example: 'none' },
                    {
                      type: 'object',
                      properties: {
                        type: { type: 'string', example: 'AES256' },
                        enabled: { type: 'boolean', example: true },
                        kms_key_id: { type: 'string' },
                      },
                    },
                  ],
                },
              },
            },
          },
          iam_policies: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string', example: 'admin-full-access' },
                name: { type: 'string' },
                attached_to: { type: 'array', items: { oneOf: [{ type: 'string' }, { type: 'object' }] } },
                statements: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      effect: { type: 'string', example: 'Allow' },
                      actions: { type: 'array', items: { type: 'string' }, example: ['*'] },
                      resource: { oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }], example: '*' },
                      condition: { type: 'object', additionalProperties: true },
                    },
                  },
                },
              },
            },
          },
          virtual_machines: { type: 'array', items: { type: 'object', additionalProperties: true } },
          compute_instances: { type: 'array', items: { type: 'object', additionalProperties: true } },
          security_groups: { type: 'array', items: { type: 'object', additionalProperties: true } },
          firewall_rules: { type: 'array', items: { type: 'object', additionalProperties: true } },
          databases: { type: 'array', items: { type: 'object', additionalProperties: true } },
          db_instances: { type: 'array', items: { type: 'object', additionalProperties: true } },
          logging: { type: 'object', additionalProperties: true },
          audit_logging: { type: 'object', additionalProperties: true },
          cloud_audit: { type: 'object', additionalProperties: true },
        },
      },
      Finding: {
        type: 'object',
        required: ['id', 'ruleId', 'resourceType', 'resourceId', 'severity', 'title', 'explanation', 'impact', 'remediation', 'status'],
        properties: {
          id: { type: 'string', example: 'a1b2c3d4-F001' },
          ruleId: { type: 'string', example: 'SEC-AWS-KEY' },
          resourceType: { type: 'string', example: 'Secret' },
          resourceId: { type: 'string', example: '.env:L3' },
          file: { type: 'string', example: '.env' },
          line: { type: 'integer', example: 3 },
          severity: { type: 'string', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'], example: 'CRITICAL' },
          title: { type: 'string', example: 'AWS Access Key ID Exposed' },
          explanation: { type: 'string' },
          evidence: { type: 'string', description: 'Masked evidence snippet', example: 'AKIA************MPLE' },
          impact: { type: 'string' },
          remediation: { type: 'string' },
          status: { type: 'string', enum: ['OPEN'], example: 'OPEN' },
        },
      },
      SeveritySummary: {
        type: 'object',
        required: ['total', 'bySeverity', 'resourceTypes', 'analyzedAt'],
        properties: {
          total: { type: 'integer', example: 3 },
          bySeverity: {
            type: 'object',
            required: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
            properties: {
              CRITICAL: { type: 'integer', example: 1 },
              HIGH: { type: 'integer', example: 1 },
              MEDIUM: { type: 'integer', example: 1 },
              LOW: { type: 'integer', example: 0 },
              INFO: { type: 'integer', example: 0 },
            },
          },
          resourceTypes: { type: 'array', items: { type: 'string' }, example: ['StorageBucket', 'LoggingConfig'] },
          analyzedAt: { type: 'string', format: 'date-time' },
        },
      },
      AnalysisResponse: {
        type: 'object',
        required: ['analysisId', 'timestamp', 'summary', 'findings'],
        properties: {
          analysisId: { type: 'string', format: 'uuid' },
          timestamp: { type: 'string', format: 'date-time' },
          summary: { $ref: '#/components/schemas/SeveritySummary' },
          findings: { type: 'array', items: { $ref: '#/components/schemas/Finding' } },
        },
      },
      AnalysisSummaryItem: {
        type: 'object',
        required: ['analysisId', 'timestamp', 'summary'],
        properties: {
          analysisId: { type: 'string', format: 'uuid' },
          timestamp: { type: 'string', format: 'date-time' },
          summary: { $ref: '#/components/schemas/SeveritySummary' },
        },
      },
      TextScanRequest: {
        type: 'object',
        required: ['content'],
        properties: {
          content: {
            type: 'string',
            minLength: 1,
            maxLength: 350000,
            description: 'Raw configuration text (.env, Dockerfile, docker-compose.yml, Kubernetes YAML, Terraform, or Cloud JSON).',
            example: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDEBUG=true',
          },
          fileName: {
            type: 'string',
            maxLength: 120,
            default: 'config.env',
            example: '.env',
          },
        },
      },
      MultiFileScanRequest: {
        type: 'object',
        required: ['files'],
        properties: {
          files: {
            type: 'array',
            minItems: 1,
            maxItems: 20,
            items: {
              type: 'object',
              required: ['fileName', 'content'],
              properties: {
                fileName: { type: 'string', minLength: 1, maxLength: 120, example: 'Dockerfile' },
                content: { type: 'string', minLength: 1, maxLength: 350000, example: 'FROM node:latest\nUSER root' },
              },
            },
          },
        },
      },
      GitHubScanRequest: {
        type: 'object',
        description: 'Provide either `repoUrl` (full GitHub URL or `owner/repo` shorthand) or explicit `owner` + `repo` fields.',
        properties: {
          repoUrl: {
            type: 'string',
            maxLength: 300,
            example: 'https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer',
          },
          owner: {
            type: 'string',
            pattern: '^[a-zA-Z0-9_.-]+$',
            maxLength: 100,
            example: 'malikehsan0003-ai',
          },
          repo: {
            type: 'string',
            pattern: '^[a-zA-Z0-9_.-]+$',
            maxLength: 100,
            example: 'Cloud-Configuration-Security-Analyzer',
          },
        },
      },
      ScanResponse: {
        type: 'object',
        required: ['analysisId', 'timestamp', 'target', 'mode', 'scannedFiles', 'score', 'grade', 'recommendedGitignore', 'summary', 'findings'],
        properties: {
          analysisId: { type: 'string', format: 'uuid' },
          timestamp: { type: 'string', format: 'date-time' },
          target: { type: 'string', example: '.env' },
          branch: { type: 'string', example: 'main' },
          mode: { type: 'string', enum: ['text', 'files', 'github'], example: 'text' },
          scannedFiles: { type: 'array', items: { type: 'string' }, example: ['.env'] },
          score: { type: 'integer', minimum: 0, maximum: 100, example: 68 },
          grade: { type: 'string', enum: ['A+', 'A', 'B', 'C', 'D', 'F'], example: 'C' },
          recommendedGitignore: { type: 'string' },
          summary: { $ref: '#/components/schemas/SeveritySummary' },
          findings: { type: 'array', items: { $ref: '#/components/schemas/Finding' } },
        },
      },
      DemoSamplesResponse: {
        type: 'object',
        required: ['samples', 'recommendedGitignore'],
        properties: {
          samples: {
            type: 'array',
            items: {
              type: 'object',
              required: ['id', 'label', 'fileName', 'content'],
              properties: {
                id: { type: 'string', example: 'vulnerable-env' },
                label: { type: 'string', example: 'Leaked .env Secrets' },
                fileName: { type: 'string', example: '.env' },
                content: { type: 'string' },
              },
            },
          },
          recommendedGitignore: { type: 'string' },
        },
      },
      ReportResponse: {
        type: 'object',
        required: ['reportTitle', 'generatedAt', 'analysisId', 'analyzedAt', 'summary', 'findings'],
        properties: {
          reportTitle: { type: 'string', example: 'Cloud Configuration Security Analysis Report' },
          generatedAt: { type: 'string', format: 'date-time' },
          analysisId: { type: 'string', format: 'uuid' },
          analyzedAt: { type: 'string', format: 'date-time' },
          summary: { $ref: '#/components/schemas/SeveritySummary' },
          findings: { type: 'array', items: { $ref: '#/components/schemas/Finding' } },
        },
      },
      ValidationErrorResponse: {
        type: 'object',
        required: ['error'],
        properties: {
          error: { type: 'string', example: 'Validation failed: Invalid request payload.' },
          details: {
            type: 'object',
            additionalProperties: true,
            properties: {
              issues: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    path: { type: 'string', example: 'content' },
                    message: { type: 'string', example: 'Please paste configuration content to scan.' },
                    code: { type: 'string', example: 'too_small' },
                  },
                },
              },
            },
          },
        },
      },
      ErrorResponse: {
        type: 'object',
        required: ['error'],
        properties: {
          error: { type: 'string', example: 'An internal error occurred. Please try again later.' },
        },
      },
    },
    responses: {
      BadRequest: {
        description: 'Validation error or malformed request payload (`400 Bad Request`).',
        content: {
          'application/json': {
            schema: { $ref: '#/components/schemas/ValidationErrorResponse' },
          },
        },
      },
      UnprocessableEntity: {
        description: 'Semantically invalid configuration payload (`422 Unprocessable Entity`).',
        content: {
          'application/json': {
            schema: { $ref: '#/components/schemas/ValidationErrorResponse' },
          },
        },
      },
      PayloadTooLarge: {
        description: 'Payload or uploaded file exceeds size limit (`413 Payload Too Large`).',
        content: {
          'application/json': {
            schema: { $ref: '#/components/schemas/ErrorResponse' },
          },
        },
      },
      NotFound: {
        description: 'Requested resource or analysis ID was not found (`404 Not Found`).',
        content: {
          'application/json': {
            schema: { $ref: '#/components/schemas/ErrorResponse' },
          },
        },
      },
      InternalServerError: {
        description: 'Unexpected server error (`500 Internal Server Error`).',
        content: {
          'application/json': {
            schema: { $ref: '#/components/schemas/ErrorResponse' },
          },
        },
      },
    },
  },
  paths: {
    '/health': {
      get: {
        tags: ['Health'],
        summary: 'Service health and memory telemetry',
        description: 'Returns service liveness, process uptime in seconds, package version, and Node.js heap/RSS memory statistics.',
        responses: {
          200: {
            description: 'Service is healthy.',
            headers: {
              'Content-Security-Policy': { $ref: '#/components/headers/Content-Security-Policy' },
              'X-Content-Type-Options': { $ref: '#/components/headers/X-Content-Type-Options' },
            },
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/HealthResponse' },
              },
            },
          },
        },
      },
    },
    '/api/analyze': {
      post: {
        tags: ['Cloud Config Analysis'],
        summary: 'Analyze a Cloud JSON configuration (JSON body or file upload)',
        description:
          'Audits a structured cloud configuration against Storage, IAM, Network, Encryption, and Audit Logging rules. Accepts either an `application/json` body or a `multipart/form-data` `.json` file upload under field `config_file` (max 5 MB). Sensitive keys are automatically redacted in memory.',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/CloudConfigInput' },
            },
            'multipart/form-data': {
              schema: {
                type: 'object',
                required: ['config_file'],
                properties: {
                  config_file: {
                    type: 'string',
                    format: 'binary',
                    description: 'Cloud configuration `.json` file (max 5 MB).',
                  },
                },
              },
            },
          },
        },
        responses: {
          200: {
            description: 'Cloud security analysis completed.',
            headers: {
              'RateLimit-Limit': { $ref: '#/components/headers/RateLimit-Limit' },
              'RateLimit-Remaining': { $ref: '#/components/headers/RateLimit-Remaining' },
            },
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/AnalysisResponse' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          413: { $ref: '#/components/responses/PayloadTooLarge' },
          422: { $ref: '#/components/responses/UnprocessableEntity' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/analyses': {
      get: {
        tags: ['Cloud Config Analysis'],
        summary: 'List recent in-memory cloud configuration analyses',
        parameters: [
          {
            name: 'limit',
            in: 'query',
            required: false,
            description: 'Maximum number of recent analysis summaries to return (1–50).',
            schema: { type: 'integer', minimum: 1, maximum: 50, default: 50 },
          },
        ],
        responses: {
          200: {
            description: 'List of recent analysis summaries.',
            content: {
              'application/json': {
                schema: {
                  type: 'array',
                  items: { $ref: '#/components/schemas/AnalysisSummaryItem' },
                },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/analysis/{id}': {
      get: {
        tags: ['Cloud Config Analysis'],
        summary: 'Retrieve a stored cloud analysis result by ID',
        parameters: [
          {
            name: 'id',
            in: 'path',
            required: true,
            description: 'Analysis identifier returned by `POST /api/analyze`.',
            schema: { type: 'string', minLength: 1, maxLength: 64 },
          },
        ],
        responses: {
          200: {
            description: 'Full analysis result.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/AnalysisResponse' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          404: { $ref: '#/components/responses/NotFound' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/report/{analysisId}': {
      get: {
        tags: ['Reports'],
        summary: 'Export an analysis report in JSON or CSV format',
        parameters: [
          {
            name: 'analysisId',
            in: 'path',
            required: true,
            description: 'Analysis identifier returned by `POST /api/analyze`.',
            schema: { type: 'string', minLength: 1, maxLength: 64 },
          },
          {
            name: 'format',
            in: 'query',
            required: false,
            description: 'Export file format (`json` or `csv`).',
            schema: { type: 'string', enum: ['json', 'csv'], default: 'json' },
          },
        ],
        responses: {
          200: {
            description: 'Downloadable security report attachment.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ReportResponse' },
              },
              'text/csv': {
                schema: { type: 'string', example: '"Finding ID","Severity","Title"...' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          404: { $ref: '#/components/responses/NotFound' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/scan/samples': {
      get: {
        tags: ['Multi-Engine Scanners'],
        summary: 'Get built-in vulnerable demo presets and recommended .gitignore',
        responses: {
          200: {
            description: 'Demo sample configurations and recommended `.gitignore` template.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/DemoSamplesResponse' },
              },
            },
          },
        },
      },
    },
    '/api/scan/text': {
      post: {
        tags: ['Multi-Engine Scanners'],
        summary: 'Scan raw configuration text (.env, Dockerfile, Compose, YAML, Terraform, JSON)',
        description:
          'Runs the multi-engine scanner (secret detection with masking, Dockerfile/Compose checks, Kubernetes/Terraform/YAML rules, and Cloud JSON rules) on a single file payload up to 350 KB and calculates a `0–100` Security Score and `A+`–`F` grade.',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/TextScanRequest' },
            },
          },
        },
        responses: {
          200: {
            description: 'Scan completed with findings, score, and grade.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ScanResponse' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          413: { $ref: '#/components/responses/PayloadTooLarge' },
          422: { $ref: '#/components/responses/UnprocessableEntity' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/scan/files': {
      post: {
        tags: ['Multi-Engine Scanners'],
        summary: 'Batch-scan multiple configuration / IaC files in a single request',
        description:
          'Scans 1–20 files in memory across all engines (Secrets, Dockerfile, Compose, YAML/K8s/Terraform, Cloud JSON) and computes an aggregated Security Score and Grade.',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/MultiFileScanRequest' },
            },
          },
        },
        responses: {
          200: {
            description: 'Batch file scan completed.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ScanResponse' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          413: { $ref: '#/components/responses/PayloadTooLarge' },
          422: { $ref: '#/components/responses/UnprocessableEntity' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/scan/github': {
      post: {
        tags: ['Multi-Engine Scanners'],
        summary: 'Scan a public GitHub repository for leaked secrets and misconfigurations',
        description:
          'Fetches candidate configuration files (`.gitignore`, `.env*`, `Dockerfile`, `docker-compose.yml`, `render.yaml`, `main.tf`, `k8s/deployment.yaml`, etc.) from a public GitHub repository using zero-auth `ungh.cc` + `raw.githubusercontent.com` fallback.',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/GitHubScanRequest' },
            },
          },
        },
        responses: {
          200: {
            description: 'GitHub repository scan completed.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ScanResponse' },
              },
            },
          },
          400: { $ref: '#/components/responses/BadRequest' },
          422: { $ref: '#/components/responses/UnprocessableEntity' },
          500: { $ref: '#/components/responses/InternalServerError' },
        },
      },
    },
    '/api/openapi.json': {
      get: {
        tags: ['Documentation'],
        summary: 'Retrieve raw OpenAPI 3.0.3 JSON specification',
        responses: {
          200: {
            description: 'OpenAPI 3.0.3 JSON document.',
            content: {
              'application/json': {
                schema: { type: 'object', additionalProperties: true },
              },
            },
          },
        },
      },
    },
  },
};

module.exports = openApiSpec;
