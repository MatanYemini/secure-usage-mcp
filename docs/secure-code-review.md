# `secure-code-review`

Generate a prescriptive security hardening plan aligned with NIST SSDF and OWASP ASVS for a proposed change or AI-generated code snippet.

## When to call this tool

Use this tool before accepting or executing high-impact changes. It reinforces secure coding requirements, highlights risky patterns, and enumerates mitigations and verification steps.

## Input schema

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `request` | `string` | ✅ | Summary of the feature request or coding task that needs secure guardrails. |
| `code` | `string` | ❌ | Optional snippet for static analysis. The server checks against risky regex patterns. |
| `language` | `string` | ❌ | Primary programming language (e.g., `TypeScript`). Used for tailored guidance. |
| `frameworks` | `string[]` | ❌ | Optional frameworks or platforms (e.g., `Express`, `Spring Boot`). |
| `dataClassification` | `string` | ❌ | Additional sensitivity context (PII, PCI, HIPAA, etc.). |

## Response contract

The tool emits an array of content blocks. The first block is Markdown text with several sections:

- **Secure Development Guidance** – Summarises the request, stack, and data classification.
- **Baseline NIST/OWASP Controls** – Core guardrails mapped to SSDF and ASVS activities.
- **Stack-Specific Hardening** – Language/framework guidance tailored to the request (optional).
- **Code Analysis** – Inline findings derived from the provided snippet.
- **Mandatory Mitigations / Verification / Deployment** – Actionable checklist to execute before shipping.
- **Completion Checklist** – Explicit “done” criteria, including manual approvals.

Subsequent blocks may include JSON or additional content in the future. Consumers should render Markdown for operator review.

## Example invocation

```jsonc
{
  "name": "secure-code-review",
  "arguments": {
    "request": "Generate a secure user login module with MFA hooks.",
    "language": "TypeScript",
    "frameworks": ["Express"],
    "dataClassification": "PII"
  }
}
```

## Example response excerpt

```markdown
## Baseline NIST/OWASP Controls
- Map backlog items to NIST SSDF practices PO.2, PO.3, and PW.5 before coding.
- Enforce secure configurations per NIST SP 800-53 (AC, CM, SC, SI families).
...
```

## Implementation notes

- Code scanning relies on regex detection for common anti-patterns (eval, weak crypto, hard-coded secrets, insecure HTTP, etc.).
- When no findings are present, the tool explicitly states that no critical anti-patterns were detected.
- Apply the companion `secure-coding-governor` prompt to keep generated code aligned with this guidance.
