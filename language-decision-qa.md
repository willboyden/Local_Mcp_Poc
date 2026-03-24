# Language Selection for OWASP MCP Server: TypeScript vs .NET vs Python

## Question

> If the organization uses a mix of TypeScript, .NET, and some Python, which language would be best to use for this project? I'm leaning towards .NET due to its efficiency and enterprise support. But is it more difficult to integrate? Please take that into account with your recommendation.

---

## Recommendation: TypeScript — with .NET as a strong runner-up

The .NET MCP C# SDK just hit v1.0 (March 2026), co-maintained by Microsoft and Anthropic, with full support for the 2025-11-25 MCP specification. So integration difficulty is no longer the blocker it would have been a year ago. The release includes enhanced authorization flows, structured tool output, icon support, and incremental scope consent — it's genuinely feature-complete. For Claude Desktop integration, .NET servers work the same way as any other: you compile to an executable and point the config at it via stdio, like `"command": "dotnet", "args": ["run", "--project", "/path/to/server"]`.

That said, here's how the three languages stack up for **this particular project** — an OWASP code scanner for a mixed TS/.NET/Python codebase.

---

## Detailed Comparison

### TypeScript — Recommended for this project

The strongest argument isn't about TypeScript being "better" than .NET in general — it's about what this tool *does*. An OWASP code scanner needs to understand patterns across all three languages in the organization's stack. TypeScript sits in the middle of that stack: it natively understands JS/TS patterns, it can regex-match Python and C# patterns just as easily as .NET can, and critically, the scanner's own codebase stays in a language that the largest portion of the MCP ecosystem already speaks.

**Key advantages for this project:**

- **Reference SDK implementation** — The TypeScript MCP SDK is the reference implementation. Edge cases and new features (registerTool, outputSchema, structuredContent) land there first.
- **Startup speed** — Node.js cold-starts in ~50ms vs ~100ms for .NET vs ~300ms+ for Python. This matters for stdio-based MCP where the process starts per session.
- **Container efficiency** — `node:20-slim` produces smaller images than the .NET runtime image, meaning lower attack surface and faster pulls on Rancher Desktop.
- **Lockfile by default** — `npm ci` + `package-lock.json` enforces deterministic installs out of the box, directly addressing OWASP A03 (Supply Chain) with zero extra tooling.
- **Polyglot pattern matching** — The scanner reads files and matches regex patterns. This is I/O-bound work where Node.js excels. There's no cross-language impedance — TypeScript can scan .py, .cs, and .ts files equally well.

---

### C# / .NET — Strong runner-up

If this were an MCP server that needed to integrate with existing .NET services — calling internal APIs, accessing shared .NET libraries, running within the existing deployment pipeline — .NET would be the clear winner. The C# SDK now supports structured tool output, elicitation, and the enhanced authentication protocol, so no MCP features are sacrificed. The `[McpServerTool]` attribute-based approach is clean and feels native to C# developers. And .NET's raw throughput is legitimately better for CPU-bound work.

**When .NET is the right choice instead:**

- The MCP server needs to call into existing .NET services or shared libraries
- The team's strongest bench strength is C# and they'll maintain this long-term
- The scanner will evolve into a broader security tool that integrates with .NET-based CI/CD pipelines
- The organization wants to standardize all internal tooling on .NET

**The key question:** Does this scanner need to call into .NET services, or does it just read files and match patterns? If it's the latter (which it is for the OWASP code checker), the .NET runtime performance advantage doesn't materialize — this is an I/O-bound file scanner, not a compute-heavy workload.

**Integration notes for .NET:**

- Claude Desktop config: `"command": "dotnet", "args": ["run", "--project", "/path/to/MCP.Server", "--no-build"]`
- Container base: `mcr.microsoft.com/dotnet/runtime:8.0-alpine` (or .NET 9/10)
- The SDK is available via NuGet: `dotnet add package ModelContextProtocol`
- stdio transport works identically to TypeScript — no integration difficulty difference

---

### Python — Weakest choice for this use case

- Slower cold starts (~300ms+)
- No lockfile by default (requires extra tooling like pip-compile or poetry)
- The FastMCP framework is less mature than the TypeScript or C# SDKs
- Fine for quick prototyping but doesn't bring advantages for a production enterprise scanner

---

## Summary Matrix

| Factor | TypeScript | .NET (C#) | Python |
|--------|-----------|-----------|--------|
| **MCP SDK maturity** | Reference impl, features first | v1.0, feature-complete | Functional, less mature |
| **Cold start (stdio)** | ~50ms | ~100ms | ~300ms+ |
| **Container image size** | Smaller (node:20-slim) | Medium (dotnet runtime) | Larger (python:3.12-slim) |
| **Supply chain (A03)** | npm ci + lockfile by default | NuGet + lockfile available | Needs pip-compile/poetry |
| **Polyglot scanning** | Excellent (native JS/TS) | Excellent (native C#) | Good |
| **Enterprise .NET integration** | Requires bridges | Native | Requires bridges |
| **Team familiarity** | Depends on team | Strong if .NET shop | Depends on team |
| **Integration difficulty** | Low | Low (as of v1.0) | Low |

---

## Bottom Line

For an OWASP scanner that reads files across a polyglot codebase and runs containerized on Rancher Desktop, **TypeScript** gives the best combination of MCP SDK maturity, startup speed, container efficiency, and pattern-matching flexibility.

However, if the team's strongest bench strength is C# and there are plans to extend this tool to integrate with internal .NET services (calling internal APIs, accessing shared libraries), then **.NET is absolutely viable** now that the SDK is at v1.0. The integration difficulty gap has closed.

---

*Document generated March 2026 — SDK versions and capabilities should be re-verified before final decision.*
