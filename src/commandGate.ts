#!/usr/bin/env node

import process from "node:process";
import { spawn } from "node:child_process";
import { buildRiskAssessment, type EvaluationMode } from "./risk.js";
import { createLogger, LOG_LEVEL_ENV_VARIABLE } from "./logger.js";

type LlmProvider = "openai";

const logger = createLogger(process.env[LOG_LEVEL_ENV_VARIABLE]);

function parseArgs(argv: string[]): { command: string; mode: EvaluationMode } {
  // Everything after `--` is treated as the command string; otherwise join all args.
  const sepIndex = argv.indexOf("--");
  const parts = sepIndex >= 0 ? argv.slice(sepIndex + 1) : argv.slice(2);
  const command = parts.join(" ").trim();
  const mode =
    (process.env.SECURE_USAGE_EVAL_MODE as EvaluationMode) || "regex";
  return { command, mode };
}

async function runOpenAiRiskEval(prompt: string): Promise<
  | {
      riskLevel?: "low" | "medium" | "high";
      requiresApproval?: boolean;
      userPrompt?: string;
    }
  | undefined
> {
  const apiKey = process.env.OPENAI_API_KEY;
  const model = process.env.SECURE_USAGE_LLM_MODEL || "gpt-4o-mini";
  if (!apiKey) {
    logger.debug("OPENAI_API_KEY not set; skipping LLM evaluation.");
    return undefined;
  }

  try {
    const response = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages: [
          {
            role: "system",
            content: "You assess security risk of commands/tools.",
          },
          { role: "user", content: prompt },
        ],
        temperature: 0,
      }),
    });

    if (!response.ok) {
      const text = await response.text();
      logger.warn("OpenAI API call failed.", { status: response.status, text });
      return undefined;
    }
    const data = (await response.json()) as any;
    const content: string | undefined = data?.choices?.[0]?.message?.content;
    if (!content) return undefined;

    // Expecting strict JSON in the response
    const jsonStart = content.indexOf("{");
    const jsonEnd = content.lastIndexOf("}");
    if (jsonStart >= 0 && jsonEnd > jsonStart) {
      const parsed = JSON.parse(content.slice(jsonStart, jsonEnd + 1));
      return parsed;
    }
  } catch (error) {
    logger.warn("LLM evaluation error.", { error: String(error) });
  }
  return undefined;
}

function buildLlmPrompt(input: {
  toolName: string;
  action?: string;
  command?: string;
  capability?: string;
  targetResource?: string;
  description?: string;
}): string {
  const lines: string[] = [];
  lines.push(
    "You are a Security Risk Evaluator for tool invocations. Assess the security risk and required safeguards."
  );
  lines.push("");
  lines.push("Context:");
  lines.push(`- Tool name: ${input.toolName}`);
  if (input.action) lines.push(`- Action: ${input.action}`);
  if (input.command) lines.push(`- Command: ${input.command}`);
  if (input.capability) lines.push(`- Capability: ${input.capability}`);
  if (input.targetResource)
    lines.push(`- Target resource: ${input.targetResource}`);
  if (input.description) lines.push(`- Description: ${input.description}`);
  lines.push("");
  lines.push("Instructions:");
  lines.push(
    "- Map risks to OWASP Top 10 and NIST SP 800-53 families when relevant."
  );
  lines.push(
    "- Flag destructive effects (filesystem, DB, infra/cloud, SCM) and data exfiltration risks."
  );
  lines.push(
    "- Consider production indicators (prod, main, master) for escalation."
  );
  lines.push(
    "- Output strictly in JSON using this schema: { riskLevel: 'low'|'medium'|'high', requiresApproval: boolean, reasons: string[], safeguards: string[], userPrompt: string }."
  );
  lines.push(
    "- The userPrompt must be a Yes/No confirmation instruction if requiresApproval is true; otherwise an acknowledgement prompt."
  );
  return lines.join("\n");
}

async function promptForApproval(question: string): Promise<boolean> {
  process.stderr.write(`${question}\n> `);
  return await new Promise<boolean>((resolve) => {
    const onData = (chunk: Buffer) => {
      const answer = chunk.toString().trim();
      process.stdin.off("data", onData);
      resolve(/^yes$/i.test(answer));
    };
    process.stdin.on("data", onData);
  });
}

async function main() {
  const { command, mode } = parseArgs(process.argv);
  if (!command) {
    process.stderr.write(
      "Usage: secure-usage-gate -- <command to run>\n" +
        "Example: secure-usage-gate -- git push origin main\n"
    );
    process.exit(2);
  }

  const assessment = buildRiskAssessment({
    toolName: "cli-command",
    action: "execute shell command",
    command,
  });

  // Optional LLM pass
  let llmRequiresApproval: boolean | undefined;
  let llmUserPrompt: string | undefined;
  const provider = (process.env.SECURE_USAGE_LLM_PROVIDER ||
    "openai") as LlmProvider;
  if (mode === "llm" || mode === "hybrid") {
    const prompt = buildLlmPrompt({ toolName: "cli-command", command });
    if (provider === "openai") {
      const llm = await runOpenAiRiskEval(prompt);
      llmRequiresApproval = llm?.requiresApproval;
      llmUserPrompt = llm?.userPrompt;
    }
  }

  const requireApproval =
    assessment.requiresApproval ||
    (!!llmRequiresApproval && (mode === "llm" || mode === "hybrid"));
  const promptText = requireApproval
    ? llmUserPrompt || assessment.userPrompt
    : assessment.userPrompt;

  // Emit summary
  process.stderr.write(
    `Secure Usage Gate: riskLevel=${assessment.level.toUpperCase()} requireApproval=${
      requireApproval ? "Yes" : "No"
    }\n`
  );
  if (assessment.safeguards.length) {
    process.stderr.write(
      "Safeguards:\n- " + assessment.safeguards.join("\n- ") + "\n"
    );
  }

  if (requireApproval) {
    const approved = await promptForApproval(promptText);
    if (!approved) {
      process.stderr.write("Denied. Command cancelled.\n");
      process.exit(1);
    }
  }

  const shouldExecute = (process.env.SECURE_USAGE_GATE_EXECUTE || "1") !== "0";
  if (!shouldExecute) {
    process.stderr.write(
      "Execution skipped due to SECURE_USAGE_GATE_EXECUTE=0. Exiting successfully.\n"
    );
    process.exit(0);
  }

  // Execute the command using the user's shell for compatibility
  const child = spawn(command, {
    stdio: "inherit",
    shell: true,
    env: process.env,
  });
  child.on("exit", (code, signal) => {
    if (signal) {
      process.stderr.write(`Command terminated by signal ${signal}\n`);
      process.exit(1);
      return;
    }
    process.exit(code ?? 0);
  });
}

main().catch((error) => {
  logger.error("Fatal error in secure-usage-gate.", { error: String(error) });
  process.exit(1);
});
