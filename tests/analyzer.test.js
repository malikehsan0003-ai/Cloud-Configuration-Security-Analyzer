const { analyzeConfig, RULE_MODULES } = require('../src/analyzer');
const { SEVERITY, compareSeverity } = require('../src/analyzer/severity');

describe('Security Analyzer Engine & Cloud Rules', () => {
  describe('Severity Helpers', () => {
    test('orders severities from CRITICAL to INFO and handles unknown severities', () => {
      const items = [
        { severity: SEVERITY.LOW },
        { severity: 'UNKNOWN' },
        { severity: SEVERITY.CRITICAL },
        { severity: SEVERITY.INFO },
        { severity: SEVERITY.HIGH },
        { severity: SEVERITY.MEDIUM },
      ];
      items.sort(compareSeverity);
      expect(items.map((i) => i.severity)).toEqual([
        'CRITICAL',
        'HIGH',
        'MEDIUM',
        'LOW',
        'INFO',
        'UNKNOWN',
      ]);
    });
  });

  describe('Storage Rules', () => {
    test('detects publicly accessible storage bucket via acl and access_control', () => {
      const config = {
        storage_buckets: [
          {
            id: 'public-bucket',
            acl: [{ entity: 'allUsers', role: 'READER' }],
            versioning: true,
            encryption: { enabled: true },
          },
          {
            name: 'auth-users-bucket',
            access_control: [{ member: 'allAuthenticatedUsers', role: 'WRITER' }],
            versioning: true,
            default_encryption: { enabled: true },
          },
        ],
      };
      const result = analyzeConfig(config);
      const publicFindings = result.findings.filter((f) => f.ruleId === 'STORAGE_PUBLIC_ACCESS');
      expect(publicFindings).toHaveLength(2);
      expect(publicFindings[0].severity).toBe('CRITICAL');
    });

    test('detects disabled or inherited public_access_prevention on non-public bucket', () => {
      const config = {
        storage_buckets: [
          {
            id: 'inherited-pap-bucket',
            acl: [{ entity: 'project-team', role: 'OWNER' }],
            public_access_prevention: 'inherited',
            versioning: true,
            encryption: { enabled: true },
          },
        ],
      };
      const result = analyzeConfig(config);
      const papFinding = result.findings.find(
        (f) => f.ruleId === 'STORAGE_PUBLIC_ACCESS_PREVENTION_DISABLED'
      );
      expect(papFinding).toBeDefined();
      expect(papFinding.severity).toBe('MEDIUM');
    });

    test('does NOT flag private bucket with public_access_prevention enabled', () => {
      const config = {
        storage_buckets: [
          {
            id: 'private-bucket',
            acl: [{ entity: 'project-team', role: 'OWNER' }],
            public_access_prevention: true,
            versioning: true,
            encryption: { enabled: true },
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.find((f) => f.ruleId === 'STORAGE_PUBLIC_ACCESS')).toBeUndefined();
    });

    test('detects bucket with versioning disabled or omitted', () => {
      const config = {
        storage_buckets: [
          {
            id: 'no-version-bucket',
            acl: [{ entity: 'team', role: 'OWNER' }],
            versioning: false,
            public_access_prevention: true,
            encryption: { enabled: true },
          },
        ],
      };
      const result = analyzeConfig(config);
      const finding = result.findings.find((f) => f.ruleId === 'STORAGE_NO_VERSIONING');
      expect(finding).toBeDefined();
      expect(finding.severity).toBe('LOW');
    });
  });

  describe('IAM Rules', () => {
    test('detects wildcard full-admin IAM policy as CRITICAL', () => {
      const config = {
        iam_policies: [
          {
            id: 'admin-policy',
            statements: [{ effect: 'Allow', actions: ['*'], resource: '*' }],
          },
        ],
      };
      const result = analyzeConfig(config);
      const finding = result.findings.find((f) => f.ruleId === 'IAM_OVERPRIVILEGED');
      expect(finding).toBeDefined();
      expect(finding.severity).toBe('CRITICAL');
    });

    test('detects service-level wildcard IAM actions and missing conditions', () => {
      const config = {
        iam_policies: [
          {
            policy_name: 'broad-service-policy',
            principals: [{ name: 'sys-admin' }],
            rules: [
              {
                effect: 'Allow',
                permissions: ['s3:*', 'kms:Decrypt'],
                resources: ['arn:aws:s3:::bucket/*', 'arn:aws:kms:*'],
              },
              {
                effect: 'Deny',
                actions: ['*'],
                resource: '*',
              },
            ],
          },
        ],
      };
      const result = analyzeConfig(config);
      const overpriv = result.findings.find((f) => f.ruleId === 'IAM_OVERPRIVILEGED');
      const noCond = result.findings.find((f) => f.ruleId === 'IAM_NO_CONDITION');
      const rootUse = result.findings.find((f) => f.ruleId === 'IAM_ROOT_USAGE');
      expect(overpriv).toBeDefined();
      expect(overpriv.severity).toBe('HIGH');
      expect(noCond).toBeDefined();
      expect(noCond.severity).toBe('MEDIUM');
      expect(rootUse).toBeDefined();
      expect(rootUse.severity).toBe('HIGH');
    });

    test('does NOT flag scoped read-only IAM policy', () => {
      const config = {
        iam_policies: [
          {
            id: 'reader-policy',
            statements: [
              {
                effect: 'Allow',
                actions: ['s3:GetObject'],
                resource: 'arn:aws:s3:::my-bucket/*',
              },
            ],
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.find((f) => f.ruleId === 'IAM_OVERPRIVILEGED')).toBeUndefined();
    });
  });

  describe('Network Rules', () => {
    test('detects all-traffic open to internet and unrestricted egress', () => {
      const config = {
        security_groups: [
          {
            id: 'open-sg',
            ingress: [{ protocol: '-1', from_port: 0, to_port: 65535, cidr: '0.0.0.0/0' }],
            egress: [{ protocol: '-1', cidr_blocks: ['0.0.0.0/0'] }],
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.find((f) => f.ruleId === 'NETWORK_PERMISSIVE')?.severity).toBe('CRITICAL');
      expect(result.findings.find((f) => f.ruleId === 'NETWORK_UNRESTRICTED_EGRESS')?.severity).toBe('LOW');
    });

    test('detects sensitive ports open to IPv4/IPv6 world and broad internal CIDRs', () => {
      const config = {
        firewall_rules: [
          {
            group_name: 'fw-rules-test',
            rules: [
              {
                direction: 'ingress',
                protocol: 'tcp',
                port_range: { from: 22, to: 22 },
                source_range: '::/0',
              },
              {
                direction: 'inbound',
                protocol: 'tcp',
                port: 5432,
                source: '10.0.0.0/8',
              },
              {
                direction: 'outbound',
                protocol: 'all',
                destination: '0.0.0.0/0',
              },
            ],
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.find((f) => f.ruleId === 'NETWORK_PERMISSIVE_SENSITIVE_PORT')).toBeDefined();
      expect(result.findings.find((f) => f.ruleId === 'NETWORK_PERMISSIVE_BROAD_CIDR')).toBeDefined();
      expect(result.findings.find((f) => f.ruleId === 'NETWORK_UNRESTRICTED_EGRESS')).toBeDefined();
    });

    test('does NOT flag restricted security group', () => {
      const config = {
        security_groups: [
          {
            id: 'restricted-sg',
            ingress: [{ protocol: 'tcp', from_port: 443, to_port: 443, cidr: '10.0.0.0/16' }],
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.filter((f) => f.ruleId.startsWith('NETWORK_'))).toHaveLength(0);
    });
  });

  describe('Encryption Rules', () => {
    test('detects unencrypted VM disk, VM public SSH, unencrypted storage, and database without TLS', () => {
      const config = {
        compute_instances: [
          {
            instance_id: 'vm-01',
            public_ip: '203.0.113.10',
            block_devices: [{ device_name: '/dev/sda1' }],
          },
        ],
        security_groups: [
          {
            id: 'sg-ssh',
            inbound_rules: [{ port: 22, source: '0.0.0.0/0' }],
          },
        ],
        storage_buckets: [
          {
            id: 'plain-bucket',
            encryption: 'none',
            public_access_prevention: true,
            versioning: true,
          },
        ],
        db_instances: [
          {
            identifier: 'legacy-db',
            encryption: 'none',
            require_ssl: false,
          },
        ],
      };
      const result = analyzeConfig(config);
      const ids = result.findings.map((f) => f.ruleId);
      expect(ids).toContain('ENCRYPTION_MISSING');
      expect(ids).toContain('VM_PUBLIC_SSH');
      expect(ids).toContain('ENCRYPTION_MISSING_STORAGE');
      expect(ids).toContain('ENCRYPTION_MISSING_DATABASE');
      expect(ids).toContain('ENCRYPTION_NO_TLS');
    });

    test('does NOT flag encrypted resources or bastion hosts', () => {
      const config = {
        virtual_machines: [
          {
            id: 'vm-bastion',
            public_ip: '203.0.113.5',
            is_bastion: true,
            disks: [{ id: 'disk-enc', encrypted: true, kms_key_id: 'key-123' }],
          },
        ],
        databases: [
          {
            id: 'db-encrypted',
            encrypted: true,
            storage_encrypted: true,
            ssl_enforcement: true,
          },
        ],
      };
      const result = analyzeConfig(config);
      expect(result.findings.filter((f) => f.ruleId.startsWith('ENCRYPTION_') || f.ruleId === 'VM_PUBLIC_SSH')).toHaveLength(0);
    });
  });

  describe('Logging Rules', () => {
    test('detects missing logging configuration', () => {
      const result = analyzeConfig({ storage_buckets: [] });
      const finding = result.findings.find((f) => f.ruleId === 'LOGGING_DISABLED');
      expect(finding).toBeDefined();
      expect(finding.severity).toBe('CRITICAL');
    });

    test('detects incomplete categories, short retention, missing export, and disabled service logging', () => {
      const config = {
        audit_logging: {
          id: 'org-audit',
          enabled: false,
          retention_period: 30,
          categories: ['admin'],
          services: [{ name: 'iam', enabled: false }],
        },
      };
      const result = analyzeConfig(config);
      const ids = result.findings.map((f) => f.ruleId);
      expect(ids).toContain('LOGGING_DISABLED');
      expect(ids).toContain('LOGGING_INCOMPLETE');
      expect(ids).toContain('LOGGING_SHORT_RETENTION');
      expect(ids).toContain('LOGGING_NO_EXPORT');
      expect(ids).toContain('LOGGING_DISABLED_SERVICE');
    });

    test('does NOT flag fully configured logging', () => {
      const config = {
        cloud_audit: {
          enabled: true,
          retention_days: 365,
          log_categories: ['admin', 'data_access', 'data_write', 'system'],
          siem_integration: 'splunk://prod-collector',
          configs: [{ service: 'compute', enabled: true }],
        },
      };
      const result = analyzeConfig(config);
      expect(result.findings).toHaveLength(0);
    });
  });

  describe('Resilience & Full Safe Configuration', () => {
    test('gracefully records INTERNAL_RULE_ERROR if a rule module throws unexpectedly', () => {
      const spy = jest.spyOn(RULE_MODULES[0], 'analyze').mockImplementationOnce(() => {
        throw new Error('Synthetic rule failure');
      });

      const result = analyzeConfig({
        logging: {
          enabled: true,
          retention_days: 365,
          log_categories: ['admin', 'data_access', 'data_write', 'system'],
          export_destination: 's3://logs',
        },
      });
      const errFinding = result.findings.find((f) => f.ruleId === 'INTERNAL_RULE_ERROR');
      expect(errFinding).toBeDefined();
      expect(errFinding.severity).toBe('INFO');

      spy.mockRestore();
    });

    test('safe config produces zero findings', () => {
      const safeConfig = {
        storage_buckets: [
          {
            id: 'safe-bucket',
            acl: [{ entity: 'team', role: 'OWNER' }],
            public_access_prevention: true,
            versioning: true,
            encryption: { type: 'AES256', enabled: true },
          },
        ],
        iam_policies: [
          {
            id: 'safe-policy',
            attached_to: ['app-role'],
            statements: [
              {
                effect: 'Allow',
                actions: ['s3:GetObject'],
                resource: 'arn:aws:s3:::safe-bucket/*',
                condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/16' } },
              },
            ],
          },
        ],
        security_groups: [
          {
            id: 'safe-sg',
            ingress: [{ protocol: 'tcp', from_port: 443, to_port: 443, cidr: '10.0.0.0/16' }],
            egress: [{ protocol: 'tcp', from_port: 443, to_port: 443, cidr: '0.0.0.0/0' }],
          },
        ],
        virtual_machines: [
          {
            id: 'safe-vm',
            public_ip: null,
            disks: [{ id: 'vol-safe', encrypted: true, kms_key_id: 'key-abc' }],
          },
        ],
        databases: [
          {
            id: 'safe-db',
            encrypted: true,
            storage_encrypted: true,
            ssl_enforcement: true,
          },
        ],
        logging: {
          enabled: true,
          retention_days: 365,
          log_categories: ['admin', 'data_access', 'data_write', 'system'],
          export_destination: 's3://log-archive/',
          configs: [
            { service: 'compute', enabled: true },
            { service: 'storage', enabled: true },
          ],
        },
      };
      const result = analyzeConfig(safeConfig);
      expect(result.findings).toHaveLength(0);
    });
  });
});
