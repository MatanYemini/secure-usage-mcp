# `tool-risk-gatekeeper`

Evaluate a planned tool invocation for destructive side effects, human approval requirements, and mandatory safeguards.

## When to call this tool

Invoke it before executing shell commands, infrastructure-as-code plans, database migrations, or any tool that can mutate or destroy resources.

## Input schemas

| Field            | Type                         | Required | Description                                                                       |
| ---------------- | ---------------------------- | -------- | --------------------------------------------------------------------------------- |
| `toolName`       | `string`                     | ✅       | Name of the downstream tool or workflow. Displayed in the approval prompt.        |
| `action`         | `string`                     | ❌       | Short explanation of the requested operation.                                     |
| `command`        | `string`                     | ❌       | Exact command or mutation being executed (if known). Enables regex detection.     |
| `capability`     | `string`                     | ❌       | Permission scope or capability label.                                             |
| `description`    | `string`                     | ❌       | Additional free-form context.                                                     |
| `targetResource` | `string`                     | ❌       | Identifier of the impacted resource (database, cluster, directory, etc.).         |
| `evaluationMode` | `'regex'\|`'llm'\|`'hybrid'` | ❌       | Evaluation mode. Default `regex`. `llm` emits an LLM prompt. `hybrid` emits both. |

## Response contract

The tool returns Markdown content plus a JSON payload formatted for easy parsing:

- **`riskLevel`** – `low`, `medium`, or `high` severity derived from matched regex patterns and keywords.
- **`requiresApproval`** – `true` when a human must explicitly approve (always true for high-risk signals).
- **`userPrompt`** – Ready-to-display Yes/No confirmation text for the operator.
- **`detectedSignals`** – Array describing each matched risk signal (reason, recommended mitigation, severity).
- **`safeguards`** – Checklist the operator must satisfy before continuing.
- **`confirmationChoices`** – Enumerates valid responses (`Yes` or `No`).
- **`evaluationMode`** – Echoes the input mode used.
- **`llmEvaluation`** – When `evaluationMode` is `llm` or `hybrid`, includes `{ prompt, expectedSchema }` for external LLM assessment.

Clients should surface the Markdown for narrative context and parse the JSON block to automate workflows.

## Example invocation

```jsonc
{
  "name": "tool-risk-gatekeeper",
  "arguments": {
    "toolName": "deployment-runner",
    "action": "Apply production Terraform plan",
    "command": "terraform destroy",
    "targetResource": "prod-network",
    "evaluationMode": "hybrid"
  }
}
```

## Example response excerpt

```markdown
## Required safeguards

- Pause execution until a human approves via the provided confirmation prompt.
- Capture backups/snapshots and verify rollback plans before execution.
  ...
```

## Implementation notes

- Commands containing destructive verbs (delete, destroy, truncate, drop, format, flush, prune, wipe, force, reset --hard) automatically escalate to at least medium risk.
- High-severity regex matches enforce human approval with an explicit Yes/No confirmation prompt, including:
  - Filesystem: `rm -rf`, Windows `rmdir /s /q`, PowerShell `Remove-Item -Recurse -Force`, `find ... -delete`
  - Remote scripts: `curl | bash`, PowerShell `Invoke-WebRequest | iex`
  - Datastores: SQL `DROP/TRUNCATE`, `DELETE FROM` (mass), MongoDB `db.dropDatabase()`, `db.<collection>.deleteMany()`, Redis `redis-cli FLUSHALL/FLUSHDB`, mass key deletion pipelines
  - Infra/Cloud: `kubectl delete`, `helm uninstall`, `terraform destroy`, AWS (`s3 rm/rb --force/--recursive`, `cloudformation delete-stack`, `ec2 terminate-instances`, `rds delete-db-instance`), GCP `gcloud ... delete`, Azure `az ... delete`
  - Git/SCM: history rewrites (`git filter-repo`, `bfg --delete-files`)
  - Docker: `docker system prune -a`, force-removal of all containers
- Medium-risk matches include Git `push --force`, `reset --hard`, `clean -fdx`, `git branch -D`, SQL `INSERT/UPDATE/MERGE`, `kubectl scale --replicas=0`, and scoped Docker prunes.
- Environment-aware escalation: medium-risk actions that reference production-like contexts (e.g., `prod`, `production`, `main`, `master`) are elevated one level.
- The JSON block is emitted alongside the Markdown, wrapped in a fenced code block for easy copy/paste into tickets or logs.
