# MCP & OWASP Top 10

## Securing Containerized MCP Servers for Enterprise Insurance

**Architecture • Node.js • Containers • Kubernetes**

Prepared for Enterprise Security Review | March 2026

---

## Agenda

1. **What Is MCP?** — Protocol overview, architecture, and transport
2. **OWASP Top 10: 2025** — The latest critical web application security risks
3. **Enterprise Insurance Context** — Why OWASP compliance matters for insurance apps
4. **OWASP-Compliant MCP Plan** — Design principles and hardening checklist
5. **Why Node.js / TypeScript** — Type safety, speed, SDK parity, and container efficiency
6. **Sample: OWASP Code Checker MCP** — A working TypeScript MCP that scans for OWASP issues
7. **Containerization & Kubernetes** — Hardened Docker image + K8s on Rancher Desktop
8. **Implementation Roadmap** — Phased rollout for the enterprise

---

## What Is MCP?

Model Context Protocol (MCP) is an open standard that lets LLMs interact with external tools and services through a unified interface — like a USB-C port for AI applications.

### Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│     LLM      │ ──▶ │     MCP      │ ──▶ │     MCP      │ ──▶ │   Tools &    │
│ (Claude, etc)│     │    Client    │     │    Server    │     │ Data Sources │
└──────────────┘     └──────────────┘     └──────────────┘     └──────────────┘
```

### Key Concepts

- **Tools** — Functions the LLM can invoke (read files, query APIs, run checks)
- **Resources** — Structured data endpoints accessible via URI templates
- **Transports** — stdio for local servers; Streamable HTTP for remote

---

## How MCP Works: Request Lifecycle

| Step | Phase | Description |
|------|-------|-------------|
| 1 | **Discovery** | Client connects to MCP server, receives list of available tools & their schemas |
| 2 | **Selection** | LLM analyzes user request, selects appropriate tool(s) based on descriptions |
| 3 | **Invocation** | Client sends tool call with validated parameters via JSON-RPC over stdio/HTTP |
| 4 | **Execution** | Server validates input (Zod schemas), executes logic, handles errors |
| 5 | **Response** | Results returned as structured JSON or Markdown, routed back to the LLM |

> *Local MCPs use stdio transport — no network exposure, process-level isolation*

---

## OWASP Top 10: 2025

| Rank | Category | Status |
|------|----------|--------|
| **A01** | Broken Access Control | #1 since 2021 |
| **A02** | Security Misconfiguration | ↑ from #5 |
| **A03** | Software Supply Chain Failures | **NEW** |
| **A04** | Cryptographic Failures | ↓ from #2 |
| **A05** | Injection | ↓ from #3 |
| **A06** | Insecure Design | ↓ from #4 |
| **A07** | Authentication Failures | stable |
| **A08** | Software or Data Integrity Failures | stable |
| **A09** | Security Logging & Alerting Failures | stable |
| **A10** | Mishandling Exceptional Conditions | **NEW** |

Source: [owasp.org/Top10/2025](https://owasp.org/Top10/2025/)

---

## Why This Matters for Enterprise Insurance

### Unique Risks

- ⚠️ **PII/PHI** — policy holder data, claims, medical records
- ⚠️ **Regulatory** — SOC 2, HIPAA, state insurance regulations
- ⚠️ **Financial** — premium calculations, fraud detection models
- ⚠️ **Third-party integrations** — payment processors, reinsurers

### Why Containerized Local MCPs?

- ✅ Data stays on-premise — no cloud round-trips
- ✅ Container isolation — immutable, reproducible
- ✅ K8s security policies — enforced at cluster level
- ✅ Full audit trail — every tool call logged locally

> **Goal:** Every local MCP server must be containerized, pass OWASP Top 10 checks, and deploy via Kubernetes before reaching production.

---

## OWASP-Compliant MCP Design Principles

| OWASP Category | MCP Control |
|----------------|-------------|
| **A01 Access Control** | Role-based tool access; every tool annotated with required permissions; deny by default |
| **A02 Config Hardening** | No default credentials; env-based secrets; validate all server configs at startup |
| **A03 Supply Chain** | Pin dependencies; use lockfiles; audit with npm audit before deploy |
| **A05 Injection** | Zod input validation on every tool; parameterized queries; no exec()/eval() |
| **A07 Auth Failures** | Token-based auth for HTTP transport; rotate secrets; rate-limit tool invocations |
| **A09 Logging** | Structured JSON logging of all tool calls, inputs (redacted), outputs, and errors |
| **A10 Error Handling** | Fail-closed design; generic error messages externally; detailed logs internally |

*Full mapping of all 10 OWASP categories to MCP controls available in the appendix.*

---

## Why Node.js / TypeScript for MCP

### Type Safety at Build Time

TypeScript catches schema mismatches, missing fields, and type errors before the server ever runs — reducing A10 (exception handling) risks at the source.

### Reference SDK Implementation

The TypeScript MCP SDK is the reference implementation and receives features first: `registerTool`, `outputSchema`, and `structuredContent` all shipped in TypeScript first.

### Faster Cold Starts

Node.js starts in ~50ms vs ~300ms+ for Python — critical for stdio MCP where the process spins up per session on developer machines.

### Lockfile by Default

`npm ci` + `package-lock.json` enforces deterministic installs out of the box. Directly addresses OWASP A03 (Supply Chain) with zero extra tooling.

### Same-Language Scanning

A Node.js scanner natively understands JS/TS patterns. No cross-language impedance when scanning the insurance platform's own TypeScript codebase.

### Smaller Container Images

`node:20-slim` is ~50MB smaller than `python:3.12-slim`. Lower attack surface, faster pulls, less storage in the Rancher Desktop K8s cluster.

> *Framework: @modelcontextprotocol/sdk • Validation: Zod • Runtime: Node.js 20 LTS*

---

## Sample: OWASP Code Checker MCP

A local MCP server (TypeScript / MCP SDK) that scans a codebase for common OWASP violations.

### Tools

| Tool | Description |
|------|-------------|
| `owasp_scan_file` | Scan a single file for injection, hardcoded secrets, insecure crypto, and error handling issues |
| `owasp_scan_directory` | Recursively scan all files in a directory and aggregate findings by OWASP category |
| `owasp_check_dependencies` | Parse requirements.txt / package.json and flag known vulnerable or unpinned packages |
| `owasp_generate_report` | Produce a Markdown compliance report with severity, location, and remediation guidance |

> *Transport: stdio • SDK: @modelcontextprotocol/sdk (TypeScript) • Validation: Zod*

---

## Sample MCP: Architecture & Checks

### Security Checks Performed

| OWASP | What It Detects |
|-------|----------------|
| **A01** | Missing auth, permissive CORS, `cors()` with no options |
| **A02** | `DEBUG=True`, hardcoded secrets, `NODE_TLS_REJECT` off |
| **A04** | MD5/SHA1, `createHash('md5')`, weak ciphers, `verify=False` |
| **A05** | SQL concat, template literal SQL, `exec()`, `eval()`, `innerHTML` |
| **A09** | `console.log(secret)`, `print(password)`, sensitive data in logs |
| **A10** | Empty catch blocks, ignored exceptions, stack trace leaks |

### How It's Built

- ✅ McpServer with `registerTool()` API
- ✅ Zod schemas validate every input at runtime
- ✅ Regex rules mapped to OWASP categories
- ✅ Structured JSON logging to stderr
- ✅ Runs via `StdioServerTransport` — zero network
- ✅ TypeScript strict mode catches bugs at build time

```
$ claude  →  "Scan my project for OWASP issues"
→ MCP calls owasp_scan_directory  →  Returns structured findings
```

---

## Container Security Architecture

Multi-stage hardened Docker image — defense in depth at the container layer.

### Docker Build Layers

| Layer | Purpose |
|-------|---------|
| **node:20-slim** | Minimal base — no extra OS packages |
| **Multi-stage build** | npm + tsc excluded from runtime image |
| **npm ci + lockfile** | Deterministic installs, pinned dependency tree (A03) |
| **npm removed at runtime** | No package manager in final image — no runtime installs |
| **Non-root user 10001** | No shell, no home dir, no privilege escalation |

### OWASP Mapping

| OWASP | Container Control |
|-------|-------------------|
| **A01** | Non-root UID, `--cap-drop ALL`, no K8s API token |
| **A02** | Read-only rootfs, npm removed, seccomp enforced |
| **A03** | `npm ci` + lockfile, multi-stage build, no pkg mgr in runtime |
| **A05** | No shell in container, scan mounts read-only |
| **A09** | JSON to stderr → K8s captures via log pipeline |
| **A10** | Resource limits, health probes, fail-closed design |

```bash
docker build -t owasp-checker-mcp:1.0.0 .   # Rancher Desktop (dockerd runtime)
```

---

## Kubernetes Deployment — Rancher Desktop

### Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  macOS Host  │ ──▶ │  K8s Cluster │ ──▶ │  owasp-mcp   │ ──▶ │   MCP Pod    │
│   Rancher    │     │  containerd  │     │  Namespace   │     │  UID 10001   │
│   Desktop    │     │   runtime    │     │PSA:restricted│     │              │
└──────────────┘     └──────────────┘     └──────────────┘     └──────────────┘
```

### Kubernetes Security Controls

| Control | Description |
|---------|-------------|
| **Pod Security Admission** | Namespace enforces 'restricted' — blocks privileged containers, host networking, root |
| **Network Policy** | Deny ALL ingress + egress — scanner reads local files only, zero network needed |
| **Resource Quotas** | CPU/memory limits per pod + namespace cap — prevents resource exhaustion (A10) |
| **ServiceAccount Hardening** | No automounted API token — container cannot talk to K8s API (A01) |
| **Read-Only Root FS** | Immutable filesystem — only /tmp writable via emptyDir (64 MB cap) |
| **Security Context** | `runAsNonRoot`, drop ALL capabilities, seccomp RuntimeDefault profile |

```bash
kubectl apply -f k8s-owasp-checker.yaml
```

---

## Containerized MCP: Integration Options

### Option A: Claude Desktop via Docker stdio

```
Claude Desktop  →  docker run -i --rm  →  Node.js MCP (stdio)  →  /scan (read-only)
```

Claude Desktop configuration:

```json
{
  "owasp_checker": {
    "command": "docker",
    "args": [
      "run", "--rm", "-i",
      "--read-only", "--cap-drop", "ALL",
      "owasp-checker-mcp:1.0.0"
    ]
  }
}
```

### Option B: Kubernetes Pod via kubectl exec

```
CI/CD Pipeline  →  kubectl exec -n owasp-mcp  →  K8s Pod (restricted)  →  Compliance Report
```

### Both options preserve

- No network access
- Read-only filesystem
- Non-root execution
- All capabilities dropped
- Seccomp profile enforced

---

## Implementation Roadmap

### Phase 1: Foundation (Weeks 1–3)

- ✅ TypeScript MCP scaffold
- ✅ Core OWASP checks
- ✅ Dockerfile + build
- ✅ Structured JSON logging

### Phase 2: Hardening (Weeks 4–6)

- ✅ Zod schema validation
- ✅ npm ci + lockfile audit
- ✅ K8s manifests + PSA
- ✅ NetworkPolicy lockdown

### Phase 3: Integration (Weeks 7–9)

- ✅ CI/CD container builds
- ✅ Rancher Desktop deploy
- ✅ Pre-commit scan hooks
- ✅ Team documentation

### Phase 4: Production (Weeks 10–12)

- ✅ SOC 2 audit alignment
- ✅ Penetration testing
- ✅ Monitoring dashboards
- ✅ Continuous rule updates

---

## Secure by Design, Isolated by Default

TypeScript MCP + OWASP Top 10 + Docker + Kubernetes = a trusted, type-safe AI integration layer for enterprise insurance.

**Next Step:** Build the image on Rancher Desktop, deploy to local K8s, run a scan against the claims service codebase.

---

*Prepared by the Enterprise Security Team — March 2026*
