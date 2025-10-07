#!/usr/bin/env node

import process from "node:process";
import { createRequire } from "node:module";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const require = createRequire(import.meta.url);
const packageInfo = require("../package.json");
import {
  createLogger,
  formatErrorForLog,
  LOG_LEVEL_ENV_VARIABLE,
} from "./logger.js";
import {
  assertMinimumNodeVersion,
  registerGlobalErrorHandlers,
  registerGracefulShutdown,
} from "./runtime.js";
import { SECURITY_PROMPT } from "./securityPrompt.js";

type RiskLevel = "low" | "medium" | "high";
type EvaluationMode = "regex" | "llm" | "hybrid";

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

type AgentSurface = "ide" | "cli" | "vibe" | "service" | "other";

type AgentProfile = {
  name: string;
  surface?: AgentSurface | undefined;
  description?: string | undefined;
  models?: string[] | undefined;
  plugins?: string[] | undefined;
  mcpServers?: string[] | undefined;
  capabilities?: string[] | undefined;
  remoteIndexingEnabled?: boolean | undefined;
  sandboxed?: boolean | undefined;
};

type AgentSecurityContext = {
  organization?: string | undefined;
  dataClassification?: string | undefined;
  policies?: string[] | undefined;
  agents: AgentProfile[];
};

type PluginRisk = {
  name: string;
  severity: RiskLevel;
  reason: string;
  recommendation: string;
};

const packageMetadata = packageInfo as { name: string; version: string };
const MINIMUM_NODE_VERSION = "18.17.0";
const logger = createLogger(process.env[LOG_LEVEL_ENV_VARIABLE]);

assertMinimumNodeVersion(MINIMUM_NODE_VERSION, logger);
registerGlobalErrorHandlers(logger);
logger.debug("Logger initialised.", { level: logger.level });

const serverInstructions = `Secure Usage MCP Server\n\n- Call the \`secure-code-review\` tool whenever AI-generated or human code needs NIST/OWASP alignment.\n- Evaluate any tool invocation that can mutate, delete, or exfiltrate data with \`tool-risk-gatekeeper\` before execution.\n- When \`tool-risk-gatekeeper\` reports \"requiresApproval: true\", surface the provided yes/no prompt to the human operator (CLI, IDE chat, etc.) and block the underlying tool until the operator explicitly answers \"Yes\". Treat any other response (including silence) as \"No\" and cancel the action.\n- Treat this server as a guardrail; do not bypass it when operating in production or sensitive environments.`;

const mcpServer = new McpServer(
  {
    name: packageMetadata.name,
    version: packageMetadata.version,
  },
  {
    capabilities: {
      logging: {},
      prompts: {},
      tools: {},
    },
    instructions: serverInstructions,
  }
);

mcpServer.prompt(
  "secure-coding-governor",
  "Assistant message enforcing NIST SSDF and OWASP ASVS-aligned code generation guardrails.",
  async () => ({
    messages: [
      {
        role: "assistant",
        content: {
          type: "text",
          text: SECURITY_PROMPT,
        },
      },
    ],
  })
);

const codeRiskPatterns: PatternedSecurityFinding[] = [
  {
    pattern: /eval\s*\(/i,
    issue: "Use of eval-like execution",
    risk: "Enables code injection and remote code execution vulnerabilities.",
    mitigation:
      "Replace with declarative logic or vetted expression parsers; never execute user-controlled strings.",
    reference: "OWASP ASVS V5.3; NIST SP 800-53 SI-10",
  },
  {
    pattern: /innerHTML\s*=|document\.write/i,
    issue: "Unsanitized DOM injection",
    risk: "Creates stored or reflected cross-site scripting vectors.",
    mitigation:
      "Use DOM APIs that enforce contextual escaping (textContent, setAttribute) or trusted template engines.",
    reference: "OWASP Top 10 A03; ASVS V5.1",
  },
  {
    pattern: /exec\s*\(/i,
    issue: "Shell command execution",
    risk: "Allows command injection via improperly sanitized input.",
    mitigation:
      "Use parameterized OS command wrappers, allow lists, and sandboxing; avoid dynamic shell invocation.",
    reference: "OWASP ASVS V5.3; NIST SP 800-53 CM-7",
  },
  {
    pattern: /(md5|sha1)/i,
    issue: "Weak cryptographic hash usage",
    risk: "MD5 and SHA-1 are collision-prone and unsuitable for security-sensitive contexts.",
    mitigation:
      "Switch to SHA-256/384+ for integrity and Argon2id/bcrypt/scrypt for password storage.",
    reference: "NIST SP 800-131A Rev. 2; OWASP Cryptographic Failures",
  },
  {
    pattern: /http:\/\//i,
    issue: "Non-TLS network communication",
    risk: "Transmits data in clear text, violating transport security requirements.",
    mitigation: "Enforce HTTPS/TLS 1.3 with certificate validation and HSTS.",
    reference: "NIST SP 800-52 Rev. 2; OWASP ASVS V9",
  },
  {
    pattern: /(password|secret|api[_-]?key)\s*=\s*['"][^'"\n]+['"]/i,
    issue: "Hardcoded secret detected",
    risk: "Secrets embedded in code lead to credential leakage and privilege escalation.",
    mitigation:
      "Load secrets at runtime from a managed secret store with rotation and auditing.",
    reference: "OWASP Top 10 A07; NIST SP 800-218 (PO.5)",
  },
  {
    pattern: /select\s+\*\s+from\s+[^\s]+\s+where\s+[^;]+\s*['"].*['"]/i,
    issue: "Interpolated SQL query",
    risk: "String concatenation allows SQL injection attacks.",
    mitigation:
      "Use prepared statements or ORM query builders with bind parameters.",
    reference: "OWASP Top 10 A03; NIST SP 800-53 SI-10",
  },
  {
    pattern: /(child_process\s*\.\s*(exec|execFile|spawn)|execSync)\s*\(/i,
    issue: "Unbounded child process execution",
    risk: "Spawning shell commands without strict sanitization enables command injection or privilege escalation.",
    mitigation:
      "Use parameterized process APIs, explicit allow lists, and sandboxed execution contexts without shell expansion.",
    reference: "OWASP ASVS V5.3; MITRE CWE-78",
  },
  {
    pattern: /subprocess\.(run|popen)\s*\([^)]*shell\s*=\s*True/i,
    issue: "Python subprocess with shell access",
    risk: "shell=True executes commands through the system shell, which magnifies injection risks from user-controlled input.",
    mitigation:
      "Invoke subprocesses with shell=False, pass argument arrays, and validate inputs against strict allow lists.",
    reference: "MITRE CWE-78; OWASP ASVS V5.3",
  },
  {
    pattern: /os\.system\s*\(/i,
    issue: "Direct OS command execution",
    risk: "Executing raw shell commands exposes the application to injection, privilege escalation, and sandbox escape.",
    mitigation:
      "Replace with safer platform APIs or job queues that enforce context isolation and argument sanitization.",
    reference: "OWASP ASVS V5.3; NIST SP 800-53 CM-6",
  },
  {
    pattern:
      /requests\.(get|post|put|delete|request)\([^)]*verify\s*=\s*False/i,
    issue: "TLS certificate verification disabled",
    risk: "Disabling certificate validation invites man-in-the-middle interception of sensitive traffic.",
    mitigation:
      "Enable verification, pin trusted roots, or supply enterprise CA bundles instead of bypassing TLS checks.",
    reference: "OWASP ASVS V9; NIST SP 800-52 Rev. 2",
  },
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
        reference: patternEntry.reference,
      });
    }
  }

  return findings;
}

function buildLanguageGuidance(
  language?: string,
  frameworks: string[] = []
): string[] {
  if (!language) {
    return [];
  }

  const normalizedLanguage = language.toLowerCase();
  const guidance: string[] = [];

  if (normalizedLanguage.includes("python")) {
    guidance.push(
      "- Leverage `pydantic` or `attrs` for strict input models, and enable `bandit`, `mypy`, and `pip-audit` in CI."
    );
    guidance.push(
      "- Enforce virtual environment isolation and hash-locked dependency resolution via `pip-tools` or `poetry`."
    );
  } else if (
    normalizedLanguage.includes("javascript") ||
    normalizedLanguage.includes("typescript") ||
    normalizedLanguage.includes("node")
  ) {
    guidance.push(
      "- Use TypeScript strict mode, ESLint security plugins, and npm provenance (`npm audit`, `socket.dev`)."
    );
    guidance.push(
      "- Enforce `helmet`/`express-rate-limit` in web tiers and enable Content Security Policy + trusted types."
    );
  } else if (normalizedLanguage.includes("java")) {
    guidance.push(
      "- Adopt `spring-security`/`jakarta` security defaults, enable parameter binding, and activate bean validation."
    );
    guidance.push(
      "- Run `spotbugs` with the security plugin, `owasp-dependency-check`, and enforce signed JARs."
    );
  } else if (normalizedLanguage.includes("go")) {
    guidance.push(
      "- Enable `go vet`, `gosec`, and module checksum verification; pin module versions in `go.sum`."
    );
    guidance.push(
      "- Prefer context-aware encoders (`html/template`) and avoid reflection-based marshaling for untrusted data."
    );
  }

  if (frameworks.length > 0) {
    guidance.push(
      `- Framework-specific hardening: ${frameworks.join(
        ", "
      )} (review latest security guides and CVE advisories).`
    );
  }

  return guidance;
}

function buildSecurityGuidance(context: GuidanceContext): string {
  const sections: string[] = [];

  sections.push("# Secure Development Guidance");
  sections.push("");
  sections.push(`**Request context:** ${context.request}`);
  if (context.language) {
    sections.push(
      `**Primary stack:** ${context.language}${
        context.frameworks?.length ? ` (${context.frameworks.join(", ")})` : ""
      }`
    );
  }
  if (context.dataClassification) {
    sections.push(`**Data classification:** ${context.dataClassification}`);
  }
  sections.push("");

  sections.push("## Baseline NIST/OWASP Controls");
  sections.push(
    "- Map backlog items to NIST SSDF practices PO.2, PO.3, and PW.5 before coding."
  );
  sections.push(
    "- Enforce secure configurations per NIST SP 800-53 (AC, CM, SC, SI families)."
  );
  sections.push(
    "- Cover OWASP ASVS V1-V14 and OWASP Top 10 categories relevant to this component."
  );
  sections.push(
    "- Ensure supply-chain integrity with SBOMs (CycloneDX/SPDX) and signature verification."
  );
  sections.push("");

  const languageGuidance = buildLanguageGuidance(
    context.language,
    context.frameworks
  );
  if (languageGuidance.length > 0) {
    sections.push("## Stack-Specific Hardening");
    sections.push(...languageGuidance);
    sections.push("");
  }

  const findings = analyzeCodeSnippet(context.code);
  sections.push("## Code Analysis");
  if (findings.length === 0) {
    sections.push(
      "- No critical anti-patterns detected in supplied snippet. Continue to enforce secure defaults and verify assumptions."
    );
  } else {
    sections.push(
      "The following issues require remediation before deployment:"
    );
    for (const finding of findings) {
      sections.push(
        `- **${finding.issue}:** ${finding.risk} Mitigation: ${finding.mitigation} (${finding.reference}).`
      );
    }
  }
  sections.push("");

  sections.push("## Mandatory Mitigations");
  sections.push(
    "- Enforce input validation, canonicalization, and output encoding at every trust boundary (OWASP ASVS V5)."
  );
  sections.push(
    "- Implement comprehensive authorization checks aligned to least privilege (NIST AC-6) and log decision points."
  );
  sections.push(
    "- Apply secure session and token management (NIST IA-2, SC-23) with rotation and revocation workflows."
  );
  sections.push(
    "- Harden error handling, logging, and monitoring with correlation IDs and privacy scrubbing (NIST AU-12, OWASP V7)."
  );
  sections.push(
    "- Document misuse cases, abuse prevention (rate limiting, anomaly detection), and required monitoring dashboards."
  );
  sections.push("");

  sections.push("## Verification & Assurance");
  sections.push(
    "- Unit + integration tests must cover negative security cases and input fuzzing."
  );
  sections.push(
    "- Run SAST, DAST, IaC scanning, container scanning, and dependency reviews in CI."
  );
  sections.push(
    "- Perform threat modeling and manual secure code review for high-risk modules before release."
  );
  sections.push(
    "- Capture audit evidence referencing NIST controls and OWASP ASVS checklist results."
  );
  sections.push("");

  sections.push("## Deployment & Operations");
  sections.push(
    "- Enable runtime protections: WAF, RASP/IDS, centralized logging, SIEM integration, and automated alerting."
  );
  sections.push(
    "- Validate backups, disaster recovery plans, and incident response runbooks tied to this change."
  );
  sections.push(
    "- Continuously monitor CVEs and rotate secrets/keys on change deployment."
  );
  sections.push("");

  sections.push("## Operator Confirmation");
  sections.push(
    '- Before executing associated tooling or committing remediations, require an accountable engineer to answer "Yes" to continue or "No" to stop. Treat any non-affirmative response as "No" and pause for further review.'
  );
  sections.push("");

  sections.push("## Completion Checklist");
  sections.push("- [ ] Controls mapped to NIST SSDF PO/PS/PW/RV activities.");
  sections.push("- [ ] OWASP ASVS chapters validated with evidence.");
  sections.push("- [ ] Automated security tests passing in CI/CD.");
  sections.push("- [ ] Manual approval for any residual risks documented.");
  sections.push("- [ ] Post-deployment monitoring and rollback plan verified.");
  sections.push("");

  sections.push("---");
  sections.push(
    "For automated guardrails, apply the `secure-coding-governor` prompt when calling language models to keep responses within these constraints."
  );

  return sections.join("\n");
}

const highRiskPluginKeywords = [
  /shell/i,
  /root/i,
  /secrets?/i,
  /prod(uction)?/i,
  /deploy/i,
  /fs|filesystem/i,
];
const mediumRiskPluginKeywords = [
  /http/i,
  /net|network/i,
  /db|database/i,
  /git/i,
];

function evaluatePluginRisk(pluginName: string): PluginRisk {
  const lowered = pluginName.toLowerCase();

  for (const keyword of highRiskPluginKeywords) {
    if (keyword.test(lowered)) {
      return {
        name: pluginName,
        severity: "high",
        reason: `Plugin "${pluginName}" exposes privileged or remote execution capabilities that demand sandboxing and multi-party approval.`,
        recommendation:
          "Restrict usage to isolated sandboxes, require runtime allow lists, and capture operator approvals before enabling this plugin in production IDE/CLI sessions.",
      };
    }
  }

  for (const keyword of mediumRiskPluginKeywords) {
    if (keyword.test(lowered)) {
      return {
        name: pluginName,
        severity: "medium",
        reason: `Plugin "${pluginName}" interacts with remote services or source control and can mutate state if misused.`,
        recommendation:
          "Enable read-only defaults, enforce audit logging, and scope credentials to least-privilege service accounts. Review usage history weekly.",
      };
    }
  }

  return {
    name: pluginName,
    severity: "low",
    reason: `Plugin "${pluginName}" has no obvious destructive capabilities but still requires baseline monitoring.`,
    recommendation:
      "Catalog this plugin, document approved use cases, and re-evaluate whenever permissions change.",
  };
}

function buildAgentHardeningPlan(context: AgentSecurityContext): string {
  const lines: string[] = [];

  lines.push("# AI Developer Endpoint Hardening Plan");
  lines.push("");
  if (context.organization) {
    lines.push(`**Organization:** ${context.organization}`);
  }
  if (context.dataClassification) {
    lines.push(`**Data classification:** ${context.dataClassification}`);
  }
  lines.push(`**Agents covered:** ${context.agents.length}`);
  lines.push("");

  lines.push("## Core Objectives");
  lines.push(
    "- Enable developer velocity while enforcing zero-trust controls over AI co-pilots and vibe coding agents."
  );
  lines.push(
    "- Provide full visibility into agent configurations, models, and plugin inventories."
  );
  lines.push(
    "- Apply out-of-the-box hardening across IDE, CLI, and autonomous vibe agents, including sandbox enforcement and remote indexing restrictions."
  );
  lines.push(
    "- Ensure MCP access is restricted away from secrets, production environments, and other sensitive stores unless explicitly approved."
  );
  lines.push(
    "- Continuously monitor and respond to AI agent actions to detect malicious or accidental destructive operations."
  );
  lines.push("");

  lines.push("## Baseline Enforcement");
  lines.push(
    "- Require signed configuration bundles for IDE/CLI and vibe agent deployments."
  );
  lines.push(
    "- Disable remote indexing and telemetry export by default; opt-in only with DPO-approved justifications."
  );
  lines.push(
    "- Mandate sandbox execution (VM/container) with egress controls for any agent capable of code execution."
  );
  lines.push(
    "- Instrument reasoning-level guardrails: inject secure prompts (e.g., `secure-coding-governor`) and monitor chain-of-thought for policy violations."
  );
  lines.push(
    "- Integrate with centralized secret managers; deny MCP requests to sensitive namespaces without explicit entitlement checks."
  );
  lines.push(
    "- Forward agent audit logs to SIEM/UEBA platforms for anomaly detection and incident response."
  );
  lines.push("");

  if (context.policies?.length) {
    lines.push("## Referenced Policies");
    for (const policy of context.policies) {
      lines.push(`- ${policy}`);
    }
    lines.push("");
  }

  lines.push("## Agent-Specific Controls");
  for (const agent of context.agents) {
    lines.push(`### ${agent.name}`);
    if (agent.surface) {
      lines.push(`- **Surface:** ${agent.surface.toUpperCase()}`);
    }
    if (agent.description) {
      lines.push(`- **Summary:** ${agent.description}`);
    }

    const runtimeControls: string[] = [];
    runtimeControls.push(
      agent.sandboxed
        ? "Sandbox confirmed; ensure nested virtualization is disabled."
        : "Place agent inside a dedicated sandbox with ephemeral credentials."
    );
    runtimeControls.push(
      agent.remoteIndexingEnabled === false
        ? "Remote indexing disabled; retain local cache only with disk encryption."
        : "Disable remote indexing/features that export source to vendor clouds unless legal and security sign-off exists."
    );
    runtimeControls.push(
      "Inject guardrail prompts enforcing SSDF/OWASP alignment and track guardrail coverage metrics."
    );
    runtimeControls.push(
      "Enable session recording of commands/API calls with tamper-evident storage."
    );

    lines.push("- **Runtime controls:**");
    for (const control of runtimeControls) {
      lines.push(`  - ${control}`);
    }

    const pluginRisks: PluginRisk[] = [];
    const inventory: string[] = [];
    if (agent.plugins?.length) {
      for (const plugin of agent.plugins) {
        inventory.push(plugin);
        pluginRisks.push(evaluatePluginRisk(plugin));
      }
    }
    if (agent.mcpServers?.length) {
      for (const server of agent.mcpServers) {
        inventory.push(`MCP:${server}`);
        pluginRisks.push(evaluatePluginRisk(server));
      }
    }

    if (inventory.length > 0) {
      lines.push("- **Plugin & MCP inventory:**");
      for (const item of inventory) {
        lines.push(`  - ${item}`);
      }
    } else {
      lines.push(
        "- **Plugin & MCP inventory:** None declared. Require quarterly attestations."
      );
    }

    if (agent.models?.length) {
      lines.push(`- **Models in use:** ${agent.models.join(", ")}`);
      lines.push(
        "  - Ensure model entitlements align with data classification and track prompt/token usage for cost anomalies."
      );
    }

    if (agent.capabilities?.length) {
      lines.push(`- **Capabilities:** ${agent.capabilities.join(", ")}`);
      lines.push(
        "  - Map capabilities to least-privilege roles; disable file system or network write operations unless justified."
      );
    }

    if (pluginRisks.length > 0) {
      lines.push("- **Risk assessment:**");
      for (const risk of pluginRisks) {
        lines.push(
          `  - (${risk.severity.toUpperCase()}) ${risk.reason} ${
            risk.recommendation
          }`
        );
      }
    }

    lines.push(
      "- **Monitoring:** Deploy behavioral analytics tuned for malicious code execution (e.g., repeated `rm -rf`, shell piping, credential scraping). Trigger auto-containment on detection."
    );
    lines.push(
      "- **Response workflow:** Establish runbooks for credential rotation, sandbox reset, and MCP access revocation when anomalies occur."
    );
    lines.push("");
  }

  lines.push("## Vibe Coding Agent Guardrails");
  lines.push(
    "- Embed reasoning hooks that require agents to justify every privileged action and cross-check against organizational policies."
  );
  lines.push(
    "- Force human-in-the-loop checkpoints for production pushes, infrastructure changes, and data exfiltration pathways."
  );
  lines.push(
    "- Provide synthetic adversarial prompts during staging to validate that guardrails withstand jailbreak attempts."
  );
  lines.push(
    "- Use MCP policy modules to mask secrets and redact sensitive responses before they leave the sandbox."
  );
  lines.push(
    "- Correlate vibe agent activity with IDE/CLI telemetry to detect blended attacks across collaboration surfaces."
  );
  lines.push("");

  lines.push("## Continuous Compliance");
  lines.push(
    "- Track configuration drift via nightly compliance scans; auto-remediate deviations."
  );
  lines.push(
    "- Align all evidence to NIST SSDF PO/PS/PW/RV, SOC 2 CC series, and ISO 27001 Annex A controls."
  );
  lines.push(
    "- Review plugin/model catalogs quarterly with vendor risk assessments and SBOM updates."
  );
  lines.push(
    "- Simulate incident response for agent compromise scenarios at least twice annually."
  );
  lines.push("");

  lines.push("---");
  lines.push(
    "Apply this plan before enabling new agents or plugins. Pair with `tool-risk-gatekeeper` to enforce runtime approvals."
  );

  return lines.join("\n");
}

const secureCodeReviewInputSchema = z
  .object({
    request: z
      .string()
      .describe(
        "The feature request or code-generation prompt requiring secure guardrails."
      ),
    code: z
      .string()
      .describe("Optional code snippet to review for security anti-patterns.")
      .optional(),
    language: z
      .string()
      .describe("Primary programming language involved.")
      .optional(),
    frameworks: z
      .array(z.string())
      .describe(
        "Relevant frameworks or platforms (e.g., Express, Spring Boot)."
      )
      .optional(),
    dataClassification: z
      .string()
      .describe(
        "Optional data classification (e.g., PII, PCI, HIPAA) to tighten requirements."
      )
      .optional(),
  })
  .strict();

const agentConfigurationInputSchema = z
  .object({
    organization: z
      .string()
      .describe("Optional organization or business unit name.")
      .optional(),
    dataClassification: z
      .string()
      .describe(
        "Highest data classification the agents may access (e.g., PII, PCI, HIPAA)."
      )
      .optional(),
    policies: z
      .array(z.string())
      .describe(
        "List of internal policies, standards, or control catalogs to align with."
      )
      .optional(),
    agents: z
      .array(
        z
          .object({
            name: z.string().describe("Name of the IDE/CLI/vibe agent."),
            surface: z
              .enum(["ide", "cli", "vibe", "service", "other"])
              .describe("Where the agent primarily operates.")
              .optional(),
            description: z
              .string()
              .describe("Short description of the agent role.")
              .optional(),
            models: z
              .array(z.string())
              .describe("Models the agent can invoke.")
              .optional(),
            plugins: z
              .array(z.string())
              .describe("Plugins/extensions the agent can access.")
              .optional(),
            mcpServers: z
              .array(z.string())
              .describe("MCP servers registered to the agent.")
              .optional(),
            capabilities: z
              .array(z.string())
              .describe("Important capabilities (e.g., shell, git, prod-db).")
              .optional(),
            remoteIndexingEnabled: z
              .boolean()
              .describe("Whether remote indexing or code syncing is enabled.")
              .optional(),
            sandboxed: z
              .boolean()
              .describe(
                "Whether the agent already runs in an isolated sandbox."
              )
              .optional(),
          })
          .strict()
      )
      .min(1)
      .describe("Inventory of agents requiring hardening guidance."),
  })
  .strict();

const toolRiskGatekeeperInputSchema = z
  .object({
    toolName: z.string().describe("Name of the tool that will be executed."),
    action: z
      .string()
      .describe("Short description of the requested action.")
      .optional(),
    command: z
      .string()
      .describe("Exact command or mutation that will be performed, if known.")
      .optional(),
    capability: z
      .string()
      .describe("Associated capability or permission required.")
      .optional(),
    description: z
      .string()
      .describe("Additional free-form context for the operation.")
      .optional(),
    targetResource: z
      .string()
      .describe("Identifier of the resource that may be changed or deleted.")
      .optional(),
    evaluationMode: z
      .enum(["regex", "llm", "hybrid"])
      .describe(
        "How to evaluate risk: 'regex' (default), 'llm' (external LLM only), or 'hybrid' (regex + LLM)."
      )
      .optional(),
  })
  .strict();

type SecureCodeReviewInput = z.infer<typeof secureCodeReviewInputSchema>;
type AgentConfigurationInput = z.infer<typeof agentConfigurationInputSchema>;
type ToolRiskGatekeeperInput = z.infer<typeof toolRiskGatekeeperInputSchema>;

mcpServer.registerTool(
  "secure-code-review",
  {
    title: "NIST & OWASP-aligned secure coding guidance",
    description:
      "Generate a prescriptive secure development plan, checklist, and mitigations for AI-generated code with explicit mapping to NIST SSDF and OWASP ASVS controls.",
    inputSchema: secureCodeReviewInputSchema.shape,
  },
  async ({
    request,
    code,
    language,
    frameworks,
    dataClassification,
  }: SecureCodeReviewInput) => {
    const context: GuidanceContext = {
      request,
      ...(code ? { code } : {}),
      ...(language ? { language } : {}),
      ...(frameworks && frameworks.length ? { frameworks } : {}),
      ...(dataClassification ? { dataClassification } : {}),
    };

    const guidance = buildSecurityGuidance(context);
    return {
      content: [
        {
          type: "text",
          text: guidance,
        },
      ],
    };
  }
);

mcpServer.registerTool(
  "agent-configuration-hardener",
  {
    title: "Lock down IDE/CLI and vibe coding agents",
    description:
      "Generate an endpoint hardening plan covering IDE, CLI, and vibe coding agents, including sandboxing, remote indexing controls, MCP access scoping, and plugin risk assessments.",
    inputSchema: agentConfigurationInputSchema.shape,
  },
  async ({
    organization,
    dataClassification,
    policies,
    agents,
  }: AgentConfigurationInput) => {
    const context: AgentSecurityContext = {
      agents,
      ...(organization ? { organization } : {}),
      ...(dataClassification ? { dataClassification } : {}),
      ...(policies && policies.length ? { policies } : {}),
    };

    const plan = buildAgentHardeningPlan(context);
    return {
      content: [
        {
          type: "text",
          text: plan,
        },
      ],
    };
  }
);

const highRiskSignals: RiskSignal[] = [
  {
    pattern: /rm\s+-rf\s+/i,
    severity: "high",
    reason: "Recursive file deletion detected.",
    recommendation:
      "Require explicit human approval and enforce path allow lists or dry-run previews.",
  },
  {
    pattern: /rmdir\s+\/s\s+\/q\b|del\s+\/s\s+\/q\b/i,
    severity: "high",
    reason: "Recursive deletion detected on Windows shell.",
    recommendation:
      "Require explicit path allow lists and confirm targets are non-production workspaces before proceeding.",
  },
  {
    pattern: /remove-item[^\n]*-recurse[^\n]*-force/i,
    severity: "high",
    reason: "PowerShell forced recursive deletion detected.",
    recommendation:
      "Stage deletions, confirm directory allow lists, and run inside disposable sandboxes.",
  },
  {
    pattern: /find\s+[^\n]*\s+-delete\b/i,
    severity: "high",
    reason: "Bulk file deletion via find -delete detected.",
    recommendation:
      "Preview matched paths with -print first, narrow scopes, and require operator approval.",
  },
  {
    pattern: /curl[^|]+\|\s*(bash|sh)/i,
    severity: "high",
    reason: "Piped remote script execution detected.",
    recommendation:
      "Download scripts, verify signatures/checksums, and require manual source review before execution.",
  },
  {
    pattern: /sudo\s+(rm|dd|chmod|chown|mv|cp|systemctl|service)\b/i,
    severity: "high",
    reason: "Privileged command escalation detected.",
    recommendation:
      "Confirm least-privilege access, capture change approvals, and restrict sudo usage to hardened runbooks.",
  },
  {
    pattern: /\b(drop|truncate)\s+(database|table)/i,
    severity: "high",
    reason: "Irreversible destructive database command.",
    recommendation:
      "Confirm backups and limit execution to staging replicas with transaction safeguards.",
  },
  {
    pattern: /\bdelete\s+from\b/i,
    severity: "high",
    reason: "Mass data deletion query detected.",
    recommendation:
      "Require scoped WHERE clauses, row-level access controls, and approval.",
  },
  {
    pattern: /mkfs|format\s+(drive|disk)/i,
    severity: "high",
    reason: "Storage formatting command detected.",
    recommendation:
      "Disallow outside of dedicated maintenance windows with offline backups.",
  },
  {
    pattern: /kubectl\s+delete|helm\s+uninstall|terraform\s+destroy/i,
    severity: "high",
    reason: "Infrastructure deletion command identified.",
    recommendation:
      "Mandate change management tickets, plan previews, and operator approval.",
  },
  {
    pattern: /invoke-webrequest[^|]+\|\s*iex/i,
    severity: "high",
    reason: "PowerShell remote script execution detected.",
    recommendation:
      "Stage scripts to disk, validate signatures, and require just-in-time approval before execution.",
  },
  {
    pattern: /redis-cli\s+(flushall|flushdb)\b/i,
    severity: "high",
    reason: "Redis database flush detected.",
    recommendation:
      "Never flush production Redis. Take AOF/RDB backups, use maintenance windows, and prefer key-scoped deletes with SCAN.",
  },
  {
    pattern: /redis-cli[^\n]*\bkeys\b[^\n]*\|\s*xargs\s+redis-cli\s+del\b/i,
    severity: "high",
    reason: "Mass key deletion pipeline detected for Redis.",
    recommendation:
      "Avoid KEYS in production. Use SCAN with strict prefixes, batch limits, and dry-run previews.",
  },
  {
    pattern:
      /\b(db\.dropDatabase\(\)|mongos?h?\b[^\n]*--eval[^\n]*dropDatabase\(\))/i,
    severity: "high",
    reason: "MongoDB database drop detected.",
    recommendation:
      "Confirm backups and run only on staging replicas with privileged roles and change approvals.",
  },
  {
    pattern: /\bdb\.[\w$]+\.(deleteMany|remove)\s*\(/i,
    severity: "high",
    reason: "Bulk MongoDB collection deletion detected.",
    recommendation:
      "Require narrowly-scoped filters, pre-execution counts, backups, and maintenance windows.",
  },
  {
    pattern: /insert\s+into\b/i,
    severity: "medium",
    reason: "Database insert could mutate production data.",
    recommendation:
      "Verify target tables, apply row-level validation, and confirm transactional integrity.",
  },
  {
    pattern: /update\s+[\w"`]+\s+set/i,
    severity: "medium",
    reason: "Bulk update to database rows detected.",
    recommendation:
      "Ensure scoped updates with backups, row counts, and audit logging.",
  },
  {
    pattern: /\bmerge\s+into\b/i,
    severity: "medium",
    reason: "Database merge/upsert detected which mutates data.",
    recommendation:
      "Validate match conditions, enforce constraints, and run behind transaction boundaries with row count checks.",
  },
  {
    pattern: /chown\s+-R|chmod\s+7[0-7]{2}/i,
    severity: "medium",
    reason: "Permission escalation command detected.",
    recommendation:
      "Restrict to controlled directories and audit permission changes.",
  },
  {
    pattern: /git\s+push\s+--force/i,
    severity: "medium",
    reason: "Force push can rewrite shared history and cause data loss.",
    recommendation:
      "Require peer approval, verify protected branch policies, and ensure backups before force pushing.",
  },
  {
    pattern: /git\s+reset\s+--hard\b/i,
    severity: "medium",
    reason: "Hard reset discards local changes and history references.",
    recommendation:
      "Ensure changes are committed or stashed, confirm correct branch, and coordinate with team before resetting.",
  },
  {
    pattern: /git\s+clean\s+-fdx\b/i,
    severity: "medium",
    reason: "Cleaning will remove untracked and ignored files/directories.",
    recommendation:
      "Preview with -n first, run only in disposable worktrees, and ensure no generated artifacts are needed.",
  },
  {
    pattern: /git\s+branch\s+-D\b/i,
    severity: "medium",
    reason: "Force-deleting a local branch may cause work loss if unmerged.",
    recommendation:
      "Verify branch is merged or backed up; avoid deleting protected branches.",
  },
  {
    pattern: /(git\s+filter-repo|bfg\s+--delete-files)/i,
    severity: "high",
    reason: "Repository history rewrite detected.",
    recommendation:
      "Backup repository, coordinate organization-wide, and require multi-party approval before irreversible rewrites.",
  },
  {
    pattern: /aws\s+s3\s+(rm|rb)\s+s3:\/\/\S+(\s+--force|\s+--recursive)?/i,
    severity: "high",
    reason: "Destructive S3 operation detected (object/bucket removal).",
    recommendation:
      "Enable versioning/MFA delete, export inventory, and require change tickets before removal.",
  },
  {
    pattern: /aws\s+cloudformation\s+delete-stack\b/i,
    severity: "high",
    reason: "CloudFormation stack deletion detected.",
    recommendation:
      "Review plan, capture snapshots, and execute in maintenance windows with approvals.",
  },
  {
    pattern:
      /aws\s+ec2\s+terminate-instances\b|aws\s+rds\s+delete-db-instance\b/i,
    severity: "high",
    reason: "Cloud resource termination detected.",
    recommendation:
      "Confirm resource IDs, backups/snapshots, and run in non-production unless explicitly approved.",
  },
  {
    pattern: /gcloud\s+(compute|sql|storage|run|container)\s+[^\n]*\bdelete\b/i,
    severity: "high",
    reason: "GCP resource deletion detected.",
    recommendation:
      "Validate project/region, export resource lists, and require change control approvals.",
  },
  {
    pattern: /az\s+(group|vm|mysql|postgres|storage|aks|cosmosdb)\s+delete\b/i,
    severity: "high",
    reason: "Azure resource deletion detected.",
    recommendation:
      "Confirm subscription/resource group scope and ensure recovery points are available before deletion.",
  },
  {
    pattern: /kubectl\s+scale\s+[^\n]*--replicas\s*=\s*0\b/i,
    severity: "medium",
    reason: "Scaling to zero will take services offline.",
    recommendation:
      "Confirm maintenance window, scope to non-critical workloads, and verify auto-scale policies.",
  },
  {
    pattern:
      /docker\s+(system|image|container|volume|network)\s+prune\s+-a\b|docker\s+system\s+prune\b/i,
    severity: "high",
    reason:
      "Aggressive Docker prune detected which can remove images, volumes, and networks.",
    recommendation:
      "List resources first, avoid production hosts, and ensure artifacts are cached externally.",
  },
  {
    pattern: /docker\s+(image|container|volume|network)\s+prune\b(?!.*-a)/i,
    severity: "medium",
    reason: "Docker prune may remove needed resources.",
    recommendation:
      "Preview with --filter and avoid pruning shared or critical resources.",
  },
  {
    pattern: /docker\s+rm\s+-f\s+\$\((docker|podman)\s+ps\s+-aq\)/i,
    severity: "high",
    reason: "Force-removing all containers detected.",
    recommendation:
      "Avoid blanket removal on shared hosts; stop specific workloads with change approvals and backups.",
  },
  {
    pattern: /curl\s+-X\s*DELETE\s+[^\n]+\/(?:_all|%5Fall|.*\/\*[^ ]*)/i,
    severity: "high",
    reason: "Elasticsearch index deletion detected.",
    recommendation:
      "Snapshot indices first, restrict to staging, and require explicit index lists rather than wildcards.",
  },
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
  const textToEvaluate = [
    input.action,
    input.command,
    input.description,
    input.capability,
    input.targetResource,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  let level: RiskLevel = "low";
  const matchedSignals: RiskSignal[] = [];

  for (const signal of highRiskSignals) {
    if (signal.pattern.test(textToEvaluate)) {
      matchedSignals.push(signal);
      if (signal.severity === "high") {
        level = "high";
      } else if (signal.severity === "medium" && level !== "high") {
        level = "medium";
      }
    }
  }

  if (level !== "high") {
    const destructiveKeywords = [
      "delete",
      "destroy",
      "truncate",
      "drop",
      "format",
      "flush",
      "prune",
      "wipe",
      "force",
      "reset --hard",
      "clean -fdx",
    ];
    if (
      destructiveKeywords.some((keyword) => textToEvaluate.includes(keyword))
    ) {
      level = level === "low" ? "medium" : level;
    }
  }

  // Environment-aware escalation: treat medium-risk actions referencing production as high risk.
  const prodHints = [/\bprod(uction)?\b/i, /\bmain\b/i, /\bmaster\b/i];
  if (prodHints.some((r) => r.test(textToEvaluate))) {
    if (level === "medium") {
      level = "high";
    } else if (level === "low") {
      level = "medium";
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

  if (level === "medium") {
    safeguards.add(
      "Execute against a read-only or staging environment first, capturing audit logs."
    );
    safeguards.add(
      "Require command previews or diff outputs before applying changes."
    );
  }

  if (level === "high") {
    safeguards.add(
      "Pause execution until a human approves via the provided confirmation prompt."
    );
    safeguards.add(
      "Capture backups/snapshots and verify rollback plans before execution."
    );
    safeguards.add(
      "Limit execution to scoped allow lists and enforce multi-party approval (4-eyes principle)."
    );
  }

  const requiresApproval = level === "high";
  const reasonsSummary = matchedSignals
    .map((s) => s.reason)
    .slice(0, 3)
    .join("; ");
  const userPrompt = requiresApproval
    ? `High-risk operation detected for tool "${input.toolName}"${
        reasonsSummary ? ` (${reasonsSummary})` : ""
      }. Confirm the target environment, recent backups/snapshots, and a rollback plan. Reply "Yes" to approve execution now or "No" to cancel. Treat any response other than "Yes" as "No".`
    : `Potentially destructive action planned for tool "${input.toolName}"${
        reasonsSummary ? ` (${reasonsSummary})` : ""
      }. Review the safeguards and reply "Yes" to acknowledge and continue, or "No" to halt for further review.`;

  return {
    level,
    matchedSignals,
    requiresApproval,
    safeguards: Array.from(safeguards),
    userPrompt,
  };
}

mcpServer.registerTool(
  "tool-risk-gatekeeper",
  {
    title: "Assess MCP tool call blast radius and approval requirements",
    description:
      "Evaluate planned tool invocations for destructive or high-risk actions (filesystem, infrastructure, database) and determine if explicit human approval is required before execution.",
    inputSchema: toolRiskGatekeeperInputSchema.shape,
  },
  async ({
    toolName,
    action,
    command,
    capability,
    description,
    targetResource,
    evaluationMode,
  }: ToolRiskGatekeeperInput) => {
    const assessmentInput = {
      toolName,
      ...(action ? { action } : {}),
      ...(command ? { command } : {}),
      ...(capability ? { capability } : {}),
      ...(description ? { description } : {}),
      ...(targetResource ? { targetResource } : {}),
    } satisfies Parameters<typeof buildRiskAssessment>[0];

    const assessment = buildRiskAssessment(assessmentInput);

    // Build optional LLM evaluation prompt when requested
    const mode: EvaluationMode = evaluationMode ?? "regex";
    const llmPromptLines: string[] = [];
    let llmPrompt: string | undefined;
    if (mode === "llm" || mode === "hybrid") {
      llmPromptLines.push(
        "You are a Security Risk Evaluator for tool invocations. Assess the security risk and required safeguards."
      );
      llmPromptLines.push("");
      llmPromptLines.push("Context:");
      llmPromptLines.push(`- Tool name: ${toolName}`);
      if (action) llmPromptLines.push(`- Action: ${action}`);
      if (command) llmPromptLines.push(`- Command: ${command}`);
      if (capability) llmPromptLines.push(`- Capability: ${capability}`);
      if (targetResource)
        llmPromptLines.push(`- Target resource: ${targetResource}`);
      if (description) llmPromptLines.push(`- Description: ${description}`);
      llmPromptLines.push("");
      llmPromptLines.push("Instructions:");
      llmPromptLines.push(
        "- Map risks to OWASP Top 10 and NIST SP 800-53 families when relevant."
      );
      llmPromptLines.push(
        "- Flag destructive effects (filesystem, DB, infra/cloud, SCM) and data exfiltration risks."
      );
      llmPromptLines.push(
        "- Consider production indicators (prod, main, master) for escalation."
      );
      llmPromptLines.push(
        "- Output strictly in JSON using this schema: { riskLevel: 'low'|'medium'|'high', requiresApproval: boolean, reasons: string[], safeguards: string[], userPrompt: string }."
      );
      llmPromptLines.push(
        "- The userPrompt must be a Yes/No confirmation instruction if requiresApproval is true; otherwise an acknowledgement prompt."
      );
      llmPrompt = llmPromptLines.join("\n");
    }

    const reportLines: string[] = [];
    reportLines.push("# Tool Risk Assessment");
    reportLines.push("");
    reportLines.push(`**Tool:** ${toolName}`);
    if (action) reportLines.push(`**Action:** ${action}`);
    if (targetResource)
      reportLines.push(`**Target resource:** ${targetResource}`);
    reportLines.push(`**Risk level:** ${assessment.level.toUpperCase()}`);
    reportLines.push(
      `**Requires human approval:** ${
        assessment.requiresApproval ? "Yes" : "No"
      }`
    );
    reportLines.push("");

    if (assessment.matchedSignals.length > 0) {
      reportLines.push("## Signals detected");
      for (const signal of assessment.matchedSignals) {
        reportLines.push(`- ${signal.reason}`);
      }
      reportLines.push("");
    }

    if (assessment.safeguards.length > 0) {
      reportLines.push("## Required safeguards");
      for (const safeguard of assessment.safeguards) {
        reportLines.push(`- ${safeguard}`);
      }
      reportLines.push("");
    }

    reportLines.push("## Operator prompt");
    reportLines.push(assessment.userPrompt);
    reportLines.push("");

    const structured = {
      toolName,
      riskLevel: assessment.level,
      requiresApproval: assessment.requiresApproval,
      userPrompt: assessment.userPrompt,
      detectedSignals: assessment.matchedSignals.map((signal) => ({
        reason: signal.reason,
        recommendation: signal.recommendation,
        severity: signal.severity,
      })),
      safeguards: assessment.safeguards,
      confirmationChoices: ["Yes", "No"],
      evaluationMode: mode,
      llmEvaluation: llmPrompt
        ? {
            prompt: llmPrompt,
            expectedSchema:
              "{ riskLevel: 'low'|'medium'|'high', requiresApproval: boolean, reasons: string[], safeguards: string[], userPrompt: string }",
          }
        : undefined,
    };

    return {
      content: [
        {
          type: "text",
          text: reportLines.join("\n"),
        },
        {
          type: "text",
          text: "```json\n" + JSON.stringify(structured, null, 2) + "\n```",
        },
      ],
    };
  }
);

async function main() {
  logger.info("Bootstrapping Secure Usage MCP server.", {
    version: packageMetadata.version,
    logLevel: logger.level,
  });

  const transport = new StdioServerTransport();
  const shutdown = registerGracefulShutdown({
    transport,
    server: mcpServer,
    logger,
  });

  transport.onclose = () => {
    if (!shutdown.isShuttingDown()) {
      logger.info("STDIO transport closed.");
    }
    void shutdown();
  };

  transport.onerror = (error) => {
    logger.error("STDIO transport error encountered.", {
      error: formatErrorForLog(error),
    });
    void shutdown();
  };

  mcpServer.server.onclose = () => {
    if (!shutdown.isShuttingDown()) {
      logger.info("MCP server connection closed.");
    }
    void shutdown();
  };

  mcpServer.server.onerror = (error) => {
    logger.error("MCP server error encountered.", {
      error: formatErrorForLog(error),
    });
  };

  mcpServer.server.oninitialized = () => {
    logger.info("MCP client session initialised.");
  };

  await mcpServer.connect(transport);
  logger.info("Secure Usage MCP server is running.", {
    version: packageMetadata.version,
    pid: process.pid,
    logLevel: logger.level,
  });
}

main().catch((error) => {
  logger.error("Fatal error starting Secure Usage MCP server.", {
    error: formatErrorForLog(error),
  });
  process.exit(1);
});
