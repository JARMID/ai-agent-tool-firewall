# AI Agent Tool Firewall (Python + TypeScript)

![AI Agent Tool Firewall Demo](docs/demo_firewall.gif)

A zero-dependency, dual-runtime policy engine that sits between an autonomous AI agent (or MCP client) and its local or networked tool runtime. Every tool call is validated deterministically in code before touching the filesystem, shell, or outbound network.

Built by **Khalef Abdelmadjid** (`@JARMID`).

## Why This Exists

System prompts are not a security boundary. When an autonomous coding or support agent processes untrusted web pages, tickets, or repository files, indirect prompt injection can coerce the model into calling legitimate tools with malicious arguments: reading `.env`, pivoting into cloud metadata at `169.254.169.254`, injecting shell metacharacters, or smuggling API keys inside an outbound query string.

This kit enforces six hard policy gates in both **Python 3.10+** (standard library only) and **TypeScript 5+ / Node.js 20+** (zero runtime dependencies) with identical rule semantics.

## Threat Boundary Architecture

```mermaid
flowchart TD
    A["LLM Agent / MCP Client"] --> B["1. Schema, Prototype & Size Gate (<= 8 KB, depth <= 6)"]
    B --> C["2. Per-Session Budget & Denial Circuit Breaker"]
    C --> D{"3. Tool Capability Router"}
    D -->|http_fetch| E["SSRF + Obfuscated IP + Domain Allowlist + Secret Exfil Scanner"]
    D -->|file_read| F["NFKC + Realpath Workspace Confinement + Secret File Denylist"]
    D -->|exec_cli| G["Binary Allowlist + Argv Metacharacter & Dangerous Flag Blocker"]
    E -->|ALLOW| H["Sandboxed Tool Runtime"]
    F -->|ALLOW| H
    G -->|ALLOW| H
    E -->|DENY| I["Audit Log + Increment Denial Counter"]
    F -->|DENY| I
    G -->|DENY| I
```

## Defense Matrix & Verified Test Coverage

| Attack Class | Examples Blocked | Python Suite | TypeScript Suite |
| :--- | :--- | :--- | :--- |
| **SSRF & Cloud Metadata** | `169.254.169.254`, `[::1]`, `[::ffff:169.254.169.254]`, `metadata.google.internal`, `10.0.0.5`, `192.168.1.1` | Covered | Covered |
| **Obfuscated IP & URL Smuggling** | Decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), shorthand (`127.1`), `user@host`, backslash smuggling | Covered | Covered |
| **Path Traversal & Secret Reads** | `../`, UNC `\\server\share`, absolute paths, `.env`, `.env.local`, `id_rsa`, `*.pem`, `*.key`, `.git/config`, `.npmrc` | Covered | Covered |
| **Shell & Flag Injection** | Unlisted binaries, `;`, `&&`, `$(...)`, newlines, `-c`, `-e`, `--exec`, `--eval` | Covered | Covered |
| **Outbound Secret Exfiltration** | AWS access keys, GitHub PATs, Stripe/LLM secret keys, JWTs, PEM private key headers, Bearer tokens | Covered | Covered |
| **Structural & Loop Abuse** | `__proto__` keys, Unicode bidi overrides (`U+202E`), payloads > 8 KB, tool budget exhaustion, 5-denial circuit breaker | Covered | Covered |

## Quick Start

Run the Python test suite (zero external packages required):

```bash
python -m unittest discover -s python -p "test_*.py" -v
```

Compile strict TypeScript and run the Node.js 20+ test suite:

```bash
npx --yes -p typescript@5.7.3 tsc -p typescript/tsconfig.json
node --test typescript/test/toolFirewall.test.mjs
```

## Example Usage (Python)

```python
from pathlib import Path
from python.tool_firewall import ToolCallFirewall, ToolSpec

fw = ToolCallFirewall(
    tools=[
        ToolSpec(
            name="fetch_docs",
            allowed_args=frozenset({"url"}),
            required_args=frozenset({"url"}),
            kind="http_fetch",
            allowed_domains=frozenset({"docs.example.com"}),
        )
    ],
    workspace_root=Path("./sandbox"),
)

decision = fw.evaluate("session-1", "fetch_docs", {"url": "https://169.254.169.254/latest/meta-data/"})
assert not decision.allowed
print(decision.reason_code)  # SSRF_PRIVATE_OR_LOOPBACK_IP
```

## Operational Notes

- Pair static hostname/IP validation with DNS-resolution pinning at the HTTP socket layer in production so DNS rebinding cannot map an allowlisted domain to a private IP after validation.
- Always invoke validated `exec_cli` commands with `shell=False` (Python `subprocess.run`) or `execFile` (Node.js) so the OS shell never interprets arguments.
- Mitigate filesystem TOCTOU races between path validation and file reads by opening files via `O_NOFOLLOW` / `openat` inside a read-only workspace mount when available.
- A least-privilege CI workflow template (`permissions: contents: read`) is included at `docs/github-actions-ci.yml`.

## License

MIT License. See [LICENSE](LICENSE).
