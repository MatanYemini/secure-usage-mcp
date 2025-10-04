#!/usr/bin/env node

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { SECURITY_PROMPT } from './securityPrompt.js';

type RiskLevel = 'low' | 'medium' | 'high';

type RiskSignal = {
  pattern: RegExp;
  severity: RiskLevel;
  reason: string;
  recommendation: string;
};

type SecurityFinding = {
  issue: string;
  risk: string;
  mitigation: string;
  reference: string;
};

interface PatternedSecurityFinding extends SecurityFinding {
  pattern: RegExp;
}

type GuidanceContext = {
  request: string;
  code?: string;
  language?: string;
  frameworks?: string[];
  dataClassification?: string;
};

const serverInstructions = `Secure Usage MCP Server\n\n- Call the \`secure-code-review\` tool whenever AI-generated or human code needs NIST/OWASP alignment.\n- Evaluate any tool invocation that can mutate, delete, or exfiltrate data with \`tool-risk-gatekeeper\` before execution.\n- When \`tool-risk-gatekeeper\` reports \"requiresApproval: true\", surface the provided yes/no prompt to the human operator (CLI, IDE chat, etc.) and block the underlying tool until the operator explicitly answers \"Yes\". Treat any other response (including silence) as \"No\" and cancel the action.\n- Treat this server as a guardrail; do not bypass it when operating in production or sensitive environments.`;

const mcpServer = new McpServer(
  {
    name: 'secure-usage-mcp',
    version: '1.0.0'
  },
  {
    capabilities: {
      logging: {},
      prompts: {},
      tools: {}
    },
    instructions: serverInstructions
  }
);

mcpServer.prompt(
  'secure-coding-governor',
  'Assistant message enforcing NIST SSDF and OWASP ASVS-aligned code generation guardrails.',
  async () => ({
    messages: [
      {
        role: 'assistant',
        content: {
          type: 'text',
          text: SECURITY_PROMPT
        }
      }
    ]
  })
);

const codeRiskPatterns: PatternedSecurityFinding[] = [
  {
    pattern: /eval\s*\(/i,
    issue: 'Use of eval-like execution',
    risk: 'Enables code injection and remote code execution vulnerabilities.',
    mitigation: 'Replace with declarative logic or vetted expression parsers; never execute user-controlled strings.',
    reference: 'OWASP ASVS V5.3; NIST SP 800-53 SI-10'
  },
  {
    pattern: /innerHTML\s*=|document\.write/i,
    issue: 'Unsanitized DOM injection',
    risk: 'Creates stored or reflected cross-site scripting vectors.',
    mitigation: 'Use DOM APIs that enforce contextual escaping (textContent, setAttribute) or trusted template engines.',
    reference: 'OWASP Top 10 A03; ASVS V5.1'
  },
  {
    pattern: /exec\s*\(/i,
    issue: 'Shell command execution',
    risk: 'Allows command injection via improperly sanitized input.',
    mitigation: 'Use parameterized OS command wrappers, allow lists, and sandboxing; avoid dynamic shell invocation.',
    reference: 'OWASP ASVS V5.3; NIST SP 800-53 CM-7'
  },
  {
    pattern: /(md5|sha1)/i,
    issue: 'Weak cryptographic hash usage',
    risk: 'MD5 and SHA-1 are collision-prone and unsuitable for security-sensitive contexts.',
    mitigation: 'Switch to SHA-256/384+ for integrity and Argon2id/bcrypt/scrypt for password storage.',
    reference: 'NIST SP 800-131A Rev. 2; OWASP Cryptographic Failures'
  },
  {
    pattern: /http:\/\//i,
    issue: 'Non-TLS network communication',
    risk: 'Transmits data in clear text, violating transport security requirements.',
    mitigation: 'Enforce HTTPS/TLS 1.3 with certificate validation and HSTS.',
    reference: 'NIST SP 800-52 Rev. 2; OWASP ASVS V9'
  },
  {
    pattern: /(password|secret|api[_-]?key)\s*=\s*['"][^'"\n]+['"]/i,
    issue: 'Hardcoded secret detected',
    risk: 'Secrets embedded in code lead to credential leakage and privilege escalation.',
    mitigation: 'Load secrets at runtime from a managed secret store with rotation and auditing.',
    reference: 'OWASP Top 10 A07; NIST SP 800-218 (PO.5)'
  },
  {
    pattern: /select\s+\*\s+from\s+[^\s]+\s+where\s+[^;]+\s*['"].*['"]/i,
    issue: 'Interpolated SQL query',
    risk: 'String concatenation allows SQL injection attacks.',
    mitigation: 'Use prepared statements or ORM query builders with bind parameters.',
    reference: 'OWASP Top 10 A03; NIST SP 800-53 SI-10'
  },
  {
    pattern: /(child_process\s*\.\s*(exec|execFile|spawn)|execSync)\s*\(/i,
    issue: 'Unbounded child process execution',
    risk: 'Spawning shell commands without strict sanitization enables command injection or privilege escalation.',
    mitigation: 'Use parameterized process APIs, explicit allow lists, and sandboxed execution contexts without shell expansion.',
    reference: 'OWASP ASVS V5.3; MITRE CWE-78'
  },
  {
    pattern: /subprocess\.(run|popen)\s*\([^)]*shell\s*=\s*True/i,
    issue: 'Python subprocess with shell access',
    risk: 'shell=True executes commands through the system shell, which magnifies injection risks from user-controlled input.',
    mitigation: 'Invoke subprocesses with shell=False, pass argument arrays, and validate inputs against strict allow lists.',
    reference: 'MITRE CWE-78; OWASP ASVS V5.3'
  },
  {
    pattern: /os\.system\s*\(/i,
    issue: 'Direct OS command execution',
    risk: 'Executing raw shell commands exposes the application to injection, privilege escalation, and sandbox escape.',
    mitigation: 'Replace with safer platform APIs or job queues that enforce context isolation and argument sanitization.',
    reference: 'OWASP ASVS V5.3; NIST SP 800-53 CM-6'
  },
  {
    pattern: /requests\.(get|post|put|delete|request)\([^)]*verify\s*=\s*False/i,
    issue: 'TLS certificate verification disabled',
    risk: 'Disabling certificate validation invites man-in-the-middle interception of sensitive traffic.',
    mitigation: 'Enable verification, pin trusted roots, or supply enterprise CA bundles instead of bypassing TLS checks.',
    reference: 'OWASP ASVS V9; NIST SP 800-52 Rev. 2'
  }
];

function analyzeCodeSnippet(code?: string): SecurityFinding[] {
  if (!code) {
    return [];
  }

  const findings: SecurityFinding[] = [];
  for (const patternEntry of codeRiskPatterns) {
    if (patternEntry.pattern.test(code)) {
      findings.push({
        issue: patternEntry.issue,
        risk: patternEntry.risk,
        mitigation: patternEntry.mitigation,
        reference: patternEntry.reference
      });
    }
  }

  return findings;
}

function buildLanguageGuidance(language?: string, frameworks: string[] = []): string[] {
  if (!language) {
    return [];
  }

  const normalizedLanguage = language.toLowerCase();
  const guidance: string[] = [];

  if (normalizedLanguage.includes('python')) {
    guidance.push(
      '- Leverage `pydantic` or `attrs` for strict input models, and enable `bandit`, `mypy`, and `pip-audit` in CI.'
    );
    guidance.push('- Enforce virtual environment isolation and hash-locked dependency resolution via `pip-tools` or `poetry`.');
  } else if (normalizedLanguage.includes('javascript') || normalizedLanguage.includes('typescript') || normalizedLanguage.includes('node')) {
    guidance.push('- Use TypeScript strict mode, ESLint security plugins, and npm provenance (`npm audit`, `socket.dev`).');
    guidance.push('- Enforce `helmet`/`express-rate-limit` in web tiers and enable Content Security Policy + trusted types.');
  } else if (normalizedLanguage.includes('java')) {
    guidance.push('- Adopt `spring-security`/`jakarta` security defaults, enable parameter binding, and activate bean validation.');
    guidance.push('- Run `spotbugs` with the security plugin, `owasp-dependency-check`, and enforce signed JARs.');
  } else if (normalizedLanguage.includes('go')) {
    guidance.push('- Enable `go vet`, `gosec`, and module checksum verification; pin module versions in `go.sum`.');
    guidance.push('- Prefer context-aware encoders (`html/template`) and avoid reflection-based marshaling for untrusted data.');
  }

  if (frameworks.length > 0) {
    guidance.push(`- Framework-specific hardening: ${frameworks.join(', ')} (review latest security guides and CVE advisories).`);
  }

  return guidance;
}

function buildSecurityGuidance(context: GuidanceContext): string {
  const sections: string[] = [];

  sections.push('# Secure Development Guidance');
  sections.push('');
  sections.push(`**Request context:** ${context.request}`);
  if (context.language) {
    sections.push(`**Primary stack:** ${context.language}${context.frameworks?.length ? ` (${context.frameworks.join(', ')})` : ''}`);
  }
  if (context.dataClassification) {
    sections.push(`**Data classification:** ${context.dataClassification}`);
  }
  sections.push('');

  sections.push('## Baseline NIST/OWASP Controls');
  sections.push('- Map backlog items to NIST SSDF practices PO.2, PO.3, and PW.5 before coding.');
  sections.push('- Enforce secure configurations per NIST SP 800-53 (AC, CM, SC, SI families).');
  sections.push('- Cover OWASP ASVS V1-V14 and OWASP Top 10 categories relevant to this component.');
  sections.push('- Ensure supply-chain integrity with SBOMs (CycloneDX/SPDX) and signature verification.');
  sections.push('');

  const languageGuidance = buildLanguageGuidance(context.language, context.frameworks);
  if (languageGuidance.length > 0) {
    sections.push('## Stack-Specific Hardening');
    sections.push(...languageGuidance);
    sections.push('');
  }

  const findings = analyzeCodeSnippet(context.code);
  sections.push('## Code Analysis');
  if (findings.length === 0) {
    sections.push('- No critical anti-patterns detected in supplied snippet. Continue to enforce secure defaults and verify assumptions.');
  } else {
    sections.push('The following issues require remediation before deployment:');
    for (const finding of findings) {
      sections.push(`- **${finding.issue}:** ${finding.risk} Mitigation: ${finding.mitigation} (${finding.reference}).`);
    }
  }
  sections.push('');

  sections.push('## Mandatory Mitigations');
  sections.push('- Enforce input validation, canonicalization, and output encoding at every trust boundary (OWASP ASVS V5).');
  sections.push('- Implement comprehensive authorization checks aligned to least privilege (NIST AC-6) and log decision points.');
  sections.push('- Apply secure session and token management (NIST IA-2, SC-23) with rotation and revocation workflows.');
  sections.push('- Harden error handling, logging, and monitoring with correlation IDs and privacy scrubbing (NIST AU-12, OWASP V7).');
  sections.push('- Document misuse cases, abuse prevention (rate limiting, anomaly detection), and required monitoring dashboards.');
  sections.push('');

  sections.push('## Verification & Assurance');
  sections.push('- Unit + integration tests must cover negative security cases and input fuzzing.');
  sections.push('- Run SAST, DAST, IaC scanning, container scanning, and dependency reviews in CI.');
  sections.push('- Perform threat modeling and manual secure code review for high-risk modules before release.');
  sections.push('- Capture audit evidence referencing NIST controls and OWASP ASVS checklist results.');
  sections.push('');

  sections.push('## Deployment & Operations');
  sections.push('- Enable runtime protections: WAF, RASP/IDS, centralized logging, SIEM integration, and automated alerting.');
  sections.push('- Validate backups, disaster recovery plans, and incident response runbooks tied to this change.');
  sections.push('- Continuously monitor CVEs and rotate secrets/keys on change deployment.');
  sections.push('');

  sections.push('## Operator Confirmation');
  sections.push('- Before executing associated tooling or committing remediations, require an accountable engineer to answer "Yes" to continue or "No" to stop. Treat any non-affirmative response as "No" and pause for further review.');
  sections.push('');

  sections.push('## Completion Checklist');
  sections.push('- [ ] Controls mapped to NIST SSDF PO/PS/PW/RV activities.');
  sections.push('- [ ] OWASP ASVS chapters validated with evidence.');
  sections.push('- [ ] Automated security tests passing in CI/CD.');
  sections.push('- [ ] Manual approval for any residual risks documented.');
  sections.push('- [ ] Post-deployment monitoring and rollback plan verified.');
  sections.push('');

  sections.push('---');
  sections.push('For automated guardrails, apply the `secure-coding-governor` prompt when calling language models to keep responses within these constraints.');

  return sections.join('\n');
}

mcpServer.registerTool(
  'secure-code-review',
  {
    title: 'NIST & OWASP-aligned secure coding guidance',
    description:
      'Generate a prescriptive secure development plan, checklist, and mitigations for AI-generated code with explicit mapping to NIST SSDF and OWASP ASVS controls.',
    inputSchema: {
      request: z.string().describe('The feature request or code-generation prompt requiring secure guardrails.'),
      code: z.string().describe('Optional code snippet to review for security anti-patterns.').optional(),
      language: z.string().describe('Primary programming language involved.').optional(),
      frameworks: z
        .array(z.string())
        .describe('Relevant frameworks or platforms (e.g., Express, Spring Boot).')
        .optional(),
      dataClassification: z
        .string()
        .describe('Optional data classification (e.g., PII, PCI, HIPAA) to tighten requirements.')
        .optional()
    }
  },
  async ({ request, code, language, frameworks, dataClassification }) => {
    const context: GuidanceContext = {
      request,
      ...(code ? { code } : {}),
      ...(language ? { language } : {}),
      ...(frameworks && frameworks.length ? { frameworks } : {}),
      ...(dataClassification ? { dataClassification } : {})
    };

    const guidance = buildSecurityGuidance(context);
    return {
      content: [
        {
          type: 'text',
          text: guidance
        }
      ]
    };
  }
);

const highRiskSignals: RiskSignal[] = [
  {
    pattern: /rm\s+-rf\s+/i,
    severity: 'high',
    reason: 'Recursive file deletion detected.',
    recommendation: 'Require explicit human approval and enforce path allow lists or dry-run previews.'
  },
  {
    pattern: /curl[^|]+\|\s*(bash|sh)/i,
    severity: 'high',
    reason: 'Piped remote script execution detected.',
    recommendation: 'Download scripts, verify signatures/checksums, and require manual source review before execution.'
  },
  {
    pattern: /sudo\s+(rm|dd|chmod|chown|mv|cp|systemctl|service)\b/i,
    severity: 'high',
    reason: 'Privileged command escalation detected.',
    recommendation: 'Confirm least-privilege access, capture change approvals, and restrict sudo usage to hardened runbooks.'
  },
  {
    pattern: /\b(drop|truncate)\s+(database|table)/i,
    severity: 'high',
    reason: 'Irreversible destructive database command.',
    recommendation: 'Confirm backups and limit execution to staging replicas with transaction safeguards.'
  },
  {
    pattern: /\bdelete\s+from\b/i,
    severity: 'high',
    reason: 'Mass data deletion query detected.',
    recommendation: 'Require scoped WHERE clauses, row-level access controls, and approval.'
  },
  {
    pattern: /mkfs|format\s+(drive|disk)/i,
    severity: 'high',
    reason: 'Storage formatting command detected.',
    recommendation: 'Disallow outside of dedicated maintenance windows with offline backups.'
  },
  {
    pattern: /kubectl\s+delete|helm\s+uninstall|terraform\s+destroy/i,
    severity: 'high',
    reason: 'Infrastructure deletion command identified.',
    recommendation: 'Mandate change management tickets, plan previews, and operator approval.'
  },
  {
    pattern: /invoke-webrequest[^|]+\|\s*iex/i,
    severity: 'high',
    reason: 'PowerShell remote script execution detected.',
    recommendation: 'Stage scripts to disk, validate signatures, and require just-in-time approval before execution.'
  },
  {
    pattern: /insert\s+into\b/i,
    severity: 'medium',
    reason: 'Database insert could mutate production data.',
    recommendation: 'Verify target tables, apply row-level validation, and confirm transactional integrity.'
  },
  {
    pattern: /update\s+[\w"`]+\s+set/i,
    severity: 'medium',
    reason: 'Bulk update to database rows detected.',
    recommendation: 'Ensure scoped updates with backups, row counts, and audit logging.'
  },
  {
    pattern: /chown\s+-R|chmod\s+7[0-7]{2}/i,
    severity: 'medium',
    reason: 'Permission escalation command detected.',
    recommendation: 'Restrict to controlled directories and audit permission changes.'
  },
  {
    pattern: /git\s+push\s+--force/i,
    severity: 'medium',
    reason: 'Force push can rewrite shared history and cause data loss.',
    recommendation: 'Require peer approval, verify protected branch policies, and ensure backups before force pushing.'
  }
];

function assessRiskLevel(input: {
  toolName: string;
  action?: string;
  command?: string;
  description?: string;
  capability?: string;
  targetResource?: string;
}): {
  level: RiskLevel;
  matchedSignals: RiskSignal[];
} {
  const textToEvaluate = [input.action, input.command, input.description, input.capability, input.targetResource]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();

  let level: RiskLevel = 'low';
  const matchedSignals: RiskSignal[] = [];

  for (const signal of highRiskSignals) {
    if (signal.pattern.test(textToEvaluate)) {
      matchedSignals.push(signal);
      if (signal.severity === 'high') {
        level = 'high';
      } else if (signal.severity === 'medium' && level !== 'high') {
        level = 'medium';
      }
    }
  }

  if (level !== 'high') {
    const destructiveKeywords = ['delete', 'destroy', 'truncate', 'drop', 'format'];
    if (destructiveKeywords.some(keyword => textToEvaluate.includes(keyword))) {
      level = level === 'low' ? 'medium' : level;
    }
  }

  return { level, matchedSignals };
}

function buildRiskAssessment(input: {
  toolName: string;
  action?: string;
  command?: string;
  description?: string;
  capability?: string;
  targetResource?: string;
}): {
  level: RiskLevel;
  matchedSignals: RiskSignal[];
  requiresApproval: boolean;
  safeguards: string[];
  userPrompt: string;
} {
  const { level, matchedSignals } = assessRiskLevel(input);

  const safeguards = new Set<string>();
  for (const signal of matchedSignals) {
    safeguards.add(signal.recommendation);
  }

  if (level === 'medium') {
    safeguards.add('Execute against a read-only or staging environment first, capturing audit logs.');
    safeguards.add('Require command previews or diff outputs before applying changes.');
  }

  if (level === 'high') {
    safeguards.add('Pause execution until a human approves via the provided confirmation prompt.');
    safeguards.add('Capture backups/snapshots and verify rollback plans before execution.');
    safeguards.add('Limit execution to scoped allow lists and enforce multi-party approval (4-eyes principle).');
  }

  const requiresApproval = level === 'high';
  const userPrompt = requiresApproval
    ? `High-risk operation detected for tool "${input.toolName}". Explain the intent, confirm recent backups, and respond with "Yes" to approve running ${input.toolName} now or "No" to cancel. Any non-affirmative response must be treated as "No".`
    : `Review the suggested safeguards before running tool "${input.toolName}". Respond with "Yes" to acknowledge and continue, or "No" to halt for further review.`;

  return {
    level,
    matchedSignals,
    requiresApproval,
    safeguards: Array.from(safeguards),
    userPrompt
  };
}

mcpServer.registerTool(
  'tool-risk-gatekeeper',
  {
    title: 'Assess MCP tool call blast radius and approval requirements',
    description:
      'Evaluate planned tool invocations for destructive or high-risk actions (filesystem, infrastructure, database) and determine if explicit human approval is required before execution.',
    inputSchema: {
      toolName: z.string().describe('Name of the tool that will be executed.'),
      action: z.string().describe('Short description of the requested action.').optional(),
      command: z.string().describe('Exact command or mutation that will be performed, if known.').optional(),
      capability: z.string().describe('Associated capability or permission required.').optional(),
      description: z.string().describe('Additional free-form context for the operation.').optional(),
      targetResource: z.string().describe('Identifier of the resource that may be changed or deleted.').optional()
    }
  },
  async ({ toolName, action, command, capability, description, targetResource }) => {
    const assessmentInput = {
      toolName,
      ...(action ? { action } : {}),
      ...(command ? { command } : {}),
      ...(capability ? { capability } : {}),
      ...(description ? { description } : {}),
      ...(targetResource ? { targetResource } : {})
    } satisfies Parameters<typeof buildRiskAssessment>[0];

    const assessment = buildRiskAssessment(assessmentInput);

    const reportLines: string[] = [];
    reportLines.push('# Tool Risk Assessment');
    reportLines.push('');
    reportLines.push(`**Tool:** ${toolName}`);
    if (action) reportLines.push(`**Action:** ${action}`);
    if (targetResource) reportLines.push(`**Target resource:** ${targetResource}`);
    reportLines.push(`**Risk level:** ${assessment.level.toUpperCase()}`);
    reportLines.push(`**Requires human approval:** ${assessment.requiresApproval ? 'Yes' : 'No'}`);
    reportLines.push('');

    if (assessment.matchedSignals.length > 0) {
      reportLines.push('## Signals detected');
      for (const signal of assessment.matchedSignals) {
        reportLines.push(`- ${signal.reason}`);
      }
      reportLines.push('');
    }

    if (assessment.safeguards.length > 0) {
      reportLines.push('## Required safeguards');
      for (const safeguard of assessment.safeguards) {
        reportLines.push(`- ${safeguard}`);
      }
      reportLines.push('');
    }

    reportLines.push('## Operator prompt');
    reportLines.push(assessment.userPrompt);
    reportLines.push('');

    const structured = {
      toolName,
      riskLevel: assessment.level,
      requiresApproval: assessment.requiresApproval,
      userPrompt: assessment.userPrompt,
      detectedSignals: assessment.matchedSignals.map(signal => ({
        reason: signal.reason,
        recommendation: signal.recommendation,
        severity: signal.severity
      })),
      safeguards: assessment.safeguards,
      confirmationChoices: ['Yes', 'No']
    };

    return {
      content: [
        {
          type: 'text',
          text: reportLines.join('\n')
        },
        {
          type: 'text',
          text: '```json\n' + JSON.stringify(structured, null, 2) + '\n```'
        }
      ]
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await mcpServer.connect(transport);
  console.error('Secure Usage MCP server is running.');
}

main().catch(error => {
  console.error('Fatal error starting Secure Usage MCP server:', error);
  process.exit(1);
});
