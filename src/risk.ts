import { z } from "zod";

export type RiskLevel = "low" | "medium" | "high";
export type EvaluationMode = "regex" | "llm" | "hybrid";

export type RiskSignal = {
  pattern: RegExp;
  severity: RiskLevel;
  reason: string;
  recommendation: string;
};

export const highRiskSignals: RiskSignal[] = [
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

export function assessRiskLevel(input: {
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

export function buildRiskAssessment(input: {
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

export const toolRiskGatekeeperInputSchema = z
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

export type ToolRiskGatekeeperInput = z.infer<
  typeof toolRiskGatekeeperInputSchema
>;
