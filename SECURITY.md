# Security policy

## Reporting a vulnerability

Report vulnerabilities in mcpfence privately through GitHub's **Security → Report a vulnerability** form on this repository, or email **contact@jankesec.com** with the subject `mcpfence security`.

Please include:

- the affected version or commit;
- a minimal reproduction — a policy file, JSON-RPC message sequence, or test case is ideal;
- the impact you observed and the assumed deployment (stdio or HTTP);
- any suggested fix.

Do not open a public issue for an unpatched vulnerability. I aim to acknowledge reports within 72 hours and to agree on a disclosure timeline with the reporter.

## Scope

In scope:

- policy bypasses: tools, URLs, hosts, or payload classes that should be refused but are forwarded;
- scanner bypasses for the payload classes in the documented corpus or signature table;
- log redaction failures, hash-chain verification gaps, or unsafe log file permissions;
- command or argument injection in the proxy, gate, CLI, or build scripts;
- symlink, path, or child-process handling issues in the proxy or gate.

Out of scope:

- actions taken by a wrapped MCP server outside the messages that traverse the fence;
- attacks that match no known signature — detection is documented as signature-based and one layer of defence;
- vulnerabilities in third-party dependencies without a demonstrated impact on mcpfence;
- findings in other repositories or products — report those to their maintainers.

## Supported versions

The latest released minor version (currently the v0.3.x TypeScript line) receives security fixes. Earlier Python prototype tags (v0.1.0, v0.2.0) are preserved for history and are not actively maintained.
