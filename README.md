# Secure Usage MCP Server

This Model Context Protocol (MCP) server enforces secure-by-design guardrails for AI-assisted development.

## Features

- **Secure coding guidance (`secure-code-review`)** – Produces a NIST SSDF and OWASP-aligned remediation plan, stack-specific hardening tips, and verification checklist. Optional code snippets are scanned for common anti-patterns (hardcoded secrets, eval, weak crypto, etc.).
- **High-risk tool mediation (`tool-risk-gatekeeper`)** – Evaluates planned tool executions for destructive operations (filesystem, infrastructure, database). Flags commands that require human approval and emits a ready-to-display confirmation prompt.
- **Reusable guardrail prompt** – Exposes the `secure-coding-governor` prompt that IDEs/agents can apply as a baseline secure coding instruction set.

## Getting Started

```bash
npm install
npm run build
npm start
```

The server communicates over STDIO. Integrate it with an MCP-compatible client (e.g., Claude Desktop, Cursor, or custom tooling) by referencing the compiled binary `secure-usage-mcp`.

## Workflow Recommendations

1. **Wrap AI code generation** by calling `secure-code-review` with the request context and candidate code. Adopt the returned mitigations before accepting any changes.
2. **Guard destructive tooling** by routing every mutation command through `tool-risk-gatekeeper`. If `requiresApproval` is `true`, surface the provided `userPrompt` to the operator and block execution until they explicitly approve.
3. **Apply the secure prompt** `secure-coding-governor` as a system/assistant message to keep large language models aligned with NIST and OWASP requirements.

## Development

- `npm run dev` – Start the TypeScript server with hot reload using `ts-node`.
- `npm run build` – Compile TypeScript to JavaScript (output in `dist/`).
- `npm start` – Run the compiled server.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
