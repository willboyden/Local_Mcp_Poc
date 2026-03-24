# OWASP Checker MCP Server (Node.js / TypeScript)

## Overview

A hardened, containerized MCP server that scans codebases for OWASP Top 10:2025
violations. Built with TypeScript and the official MCP SDK.
Designed for enterprise insurance environments running **Rancher Desktop on macOS**.

## Why Node.js / TypeScript?

- **Type safety at build time** — TypeScript catches schema mismatches and missing
  fields before the server ever runs, reducing A10 (exception handling) risks
- **Same-language scanning** — Node.js MCP servers can scan JS/TS codebases with
  native AST understanding; no cross-language impedance mismatch
- **Startup speed** — Node.js cold-starts in ~50ms vs ~300ms+ for Python, which
  matters for stdio-based MCP where the process starts per session
- **Lockfile-by-default** — `npm ci` + `package-lock.json` enforces deterministic
  installs out of the box (OWASP A03: Supply Chain)
- **MCP SDK parity** — the TypeScript SDK is the reference implementation and
  receives features first (e.g., `registerTool`, `outputSchema`, `structuredContent`)
- **Container efficiency** — Node.js slim images are ~50MB smaller than Python
  equivalents and use less runtime memory for I/O-bound workloads

## Prerequisites

- **Rancher Desktop** installed and running
- **kubectl** configured (automatic with Rancher Desktop)
- **docker** CLI available (dockerd/moby runtime recommended)

## Quick Start

### 1. Build the Container Image

```bash
docker build -t owasp-checker-mcp:1.0.0 .
```

> If using containerd runtime and you hit a BuildKit error, switch to dockerd:
> Rancher Desktop → Preferences → Container Engine → dockerd (moby) → Apply

### 2. Prepare a Scan Target

```bash
mkdir -p /tmp/scan-target
cp -r /path/to/your/project /tmp/scan-target/
```

### 3. Deploy to Kubernetes

```bash
kubectl apply -f k8s-owasp-checker.yaml
kubectl get pods -n owasp-mcp
kubectl logs -n owasp-mcp -l app.kubernetes.io/name=owasp-checker
```

### 4. Run a Scan

```bash
POD=$(kubectl get pod -n owasp-mcp -l app.kubernetes.io/name=owasp-checker \
  -o jsonpath='{.items[0].metadata.name}')

kubectl exec -n owasp-mcp $POD -- node -e "
  const fs = require('fs');
  const files = fs.readdirSync('/scan', { recursive: true });
  console.log('Files in scan target:', files.length);
"
```

### 5. Claude Desktop Integration

```json
{
  "mcpServers": {
    "owasp_checker": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-v", "/path/to/your/project:/scan:ro",
        "--read-only",
        "--tmpfs", "/tmp:size=64m",
        "--security-opt", "no-new-privileges",
        "--cap-drop", "ALL",
        "--user", "10001:10001",
        "owasp-checker-mcp:1.0.0"
      ]
    }
  }
}
```

## Security Controls

| OWASP Category | Container Control |
|----------------|-------------------|
| A01 Access Control | Non-root (UID 10001), all capabilities dropped, no K8s API token |
| A02 Misconfiguration | Read-only rootfs, npm removed from runtime, seccomp enforced |
| A03 Supply Chain | npm ci with lockfile, multi-stage build, no pkg manager in runtime |
| A05 Injection | Zod input validation, no shell, read-only scan mount |
| A09 Logging | Structured JSON to stderr → captured by K8s log pipeline |
| A10 Exceptions | TypeScript strict mode, resource limits, health probes, fail-closed |

## Project Structure

```
owasp-checker-mcp-server/
├── Dockerfile                  # Multi-stage hardened build
├── package.json                # Dependencies + scripts
├── package-lock.json           # Pinned dependency tree (A03)
├── tsconfig.json               # Strict TypeScript config
├── k8s-owasp-checker.yaml      # Full Kubernetes manifests
├── README.md                   # This file
└── src/
    └── index.ts                # MCP server with all tools
```

## Local Development

```bash
npm install
npm run build
npm start  # Runs via stdio
```

## Maintenance

```bash
# Audit dependencies
npm audit

# Rebuild
docker build --no-cache -t owasp-checker-mcp:1.0.1 .

# Rolling update
kubectl set image -n owasp-mcp deployment/owasp-checker \
  owasp-checker=owasp-checker-mcp:1.0.1
```
