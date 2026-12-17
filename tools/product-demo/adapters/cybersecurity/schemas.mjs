export const ScanAssessmentSchema = {
  type: 'object',
  required: ['scan_id', 'scan_type', 'scanner', 'target_scope', 'performed_at', 'hosts'],
  properties: {
    scan_id: { type: 'string' },
    scan_type: { type: 'string' },
    scanner: { type: 'string' },
    scanner_version: { type: 'string' },
    target_scope: {
      type: 'object',
      required: ['networks', 'port_range'],
      properties: {
        networks: { type: 'array', items: { type: 'string' } },
        port_range: { type: 'string' },
        exclusions: { type: 'array', items: { type: 'string' } },
      },
    },
    performed_at: { type: 'string', format: 'date-time' },
    completed_at: { type: 'string', format: 'date-time' },
    hosts: {
      type: 'array',
      items: {
        type: 'object',
        required: ['address', 'status', 'ports'],
        properties: {
          address: { type: 'string' },
          hostname: { type: 'string' },
          status: { type: 'string', enum: ['up', 'down'] },
          ports: {
            type: 'array',
            items: {
              type: 'object',
              required: ['port', 'protocol', 'state'],
              properties: {
                port: { type: 'number' },
                protocol: { type: 'string', enum: ['tcp', 'udp'] },
                state: { type: 'string', enum: ['open', 'closed', 'filtered'] },
                service: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    product: { type: 'string' },
                    version: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
    },
    summary: { type: 'object' },
  },
};

export const MetricClaimSchema = {
  type: 'object',
  required: ['claim_id', 'metric', 'expected_change_percent'],
  properties: {
    claim_id: { type: 'string' },
    statement: { type: 'string' },
    metric: { type: 'string', enum: ['open_tcp_ports', 'open_services', 'exposed_hosts'] },
    expected_change_percent: { type: 'number' },
    tolerance_percent: { type: 'number' },
  },
};

export function validateScanAssessment(data) {
  const errors = [];
  if (!data || typeof data !== 'object') {
    return { valid: false, errors: [{ path: '', message: 'Expected an object' }] };
  }
  for (const field of ScanAssessmentSchema.required) {
    if (data[field] === undefined || data[field] === null) {
      errors.push({ path: field, message: `Missing required field: ${field}` });
    }
  }
  if (data.target_scope && typeof data.target_scope === 'object') {
    if (!Array.isArray(data.target_scope.networks) || data.target_scope.networks.length === 0) {
      errors.push({ path: 'target_scope.networks', message: 'Must be a non-empty array of network CIDRs' });
    }
    if (!data.target_scope.port_range) {
      errors.push({ path: 'target_scope.port_range', message: 'Missing required field: port_range' });
    }
  }
  if (data.performed_at) {
    const ms = new Date(data.performed_at).getTime();
    if (isNaN(ms)) {
      errors.push({ path: 'performed_at', message: 'Invalid ISO 8601 timestamp' });
    }
  }
  if (data.hosts && !Array.isArray(data.hosts)) {
    errors.push({ path: 'hosts', message: 'Must be an array' });
  }
  return { valid: errors.length === 0, errors };
}
