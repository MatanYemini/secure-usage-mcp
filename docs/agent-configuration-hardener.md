# `agent-configuration-hardener`

Generate a comprehensive security plan for developer-facing AI agents (IDEs, CLIs, and vibe coding/automation agents). The tool inventories plugins, MCP servers, models, and capabilities, then produces hardening guidance aligned with NIST SSDF, OWASP, and zero-trust endpoint policies.

## Input Schema

```json
{
  "organization": "Acme Secure Engineering",
  "dataClassification": "PCI",
  "policies": ["NIST SSDF", "SOC 2"],
  "agents": [
    {
      "name": "Cursor",
      "surface": "ide",
      "description": "AI pair programmer inside the IDE",
      "models": ["gpt-4.1", "claude-3-opus"],
      "plugins": ["shell", "fs-inspector"],
      "mcpServers": ["secure-usage-mcp"],
      "capabilities": ["git", "shell"],
      "remoteIndexingEnabled": false,
      "sandboxed": true
    },
    {
      "name": "VibeOps",
      "surface": "vibe",
      "description": "Autonomous release orchestration agent",
      "models": ["sonnet-3.5"],
      "plugins": ["prod-deploy"],
      "capabilities": ["terraform", "kubernetes"],
      "remoteIndexingEnabled": true
    }
  ]
}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `organization` | string | optional | Business unit or team consuming the guidance. Helps contextualize controls. |
| `dataClassification` | string | optional | Highest data sensitivity the agents can reach (PII, PCI, HIPAA, confidential, etc.). |
| `policies` | string[] | optional | Internal policies, frameworks, or standards to reference in the plan. |
| `agents` | object[] | **required** | Inventory of agents that need configuration governance. Must contain at least one entry. |
| `agents[].name` | string | **required** | Friendly name of the agent or integration. |
| `agents[].surface` | `ide \| cli \| vibe \| service \| other` | optional | Primary interaction surface for the agent. |
| `agents[].description` | string | optional | Additional context about what the agent does. |
| `agents[].models` | string[] | optional | LLMs or model endpoints invoked by the agent. |
| `agents[].plugins` | string[] | optional | Extensions/plugins enabled inside the agent. Tracked for risk visibility. |
| `agents[].mcpServers` | string[] | optional | MCP servers or tools the agent can call. |
| `agents[].capabilities` | string[] | optional | Capabilities such as `shell`, `git`, `db-migrate`, `terraform`. Used to infer blast radius. |
| `agents[].remoteIndexingEnabled` | boolean | optional | Indicates if the agent syncs code to remote indexes. Guidance will enforce disabling when true/undefined. |
| `agents[].sandboxed` | boolean | optional | Whether the agent already runs inside an isolated sandbox. If `false`/undefined, the response mandates sandboxing. |

## Response Structure

The tool returns a Markdown playbook containing:

- Core objectives summarizing the guardrail posture for AI-era developer endpoints.
- Baseline enforcement directives (remote indexing restrictions, sandboxing, guardrail prompts, and MCP entitlements).
- Optional policy references when provided.
- Agent-specific sections with runtime controls, plugin/MCP inventory, model usage notes, capability scoping, and plugin risk assessments (low/medium/high with mitigation steps).
- Vibe coding agent guardrails focused on reasoning-level checks, human-in-the-loop approvals, jailbreak testing, and telemetry correlation.
- Continuous compliance tasks for drift detection, evidence collection, and incident rehearsal.

## Usage Tips

- Run this tool whenever onboarding a new IDE integration, enabling additional plugins, or granting MCP access to sensitive resources.
- Pair the generated plan with change management workflows so approvals, sandbox setup, and logging requirements are completed before enabling the agent in production.
- Feed the resulting Markdown back into governance or GRC tooling to maintain auditable records of controls applied to AI developer endpoints.
- Combine with `tool-risk-gatekeeper` to enforce runtime approvals for high-impact commands referenced in the plan.
