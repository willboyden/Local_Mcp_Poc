/**
 * OWASP Code Checker MCP Server (Node.js / TypeScript)
 * =====================================================
 * A local MCP server that scans codebases for common
 * OWASP Top 10:2025 violations.
 *
 * Transport : stdio  (local only — no network exposure)
 * Framework : @modelcontextprotocol/sdk (TypeScript)
 * Validation: Zod
 *
 * Usage:
 *   npm run build && npm start
 *
 *   Claude Desktop config:
 *   {
 *     "mcpServers": {
 *       "owasp_checker": {
 *         "command": "node",
 *         "args": ["/path/to/dist/index.js"]
 *       }
 *     }
 *   }
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const SCAN_EXTENSIONS = new Set([
  ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".rb", ".go", ".php",
]);
const MAX_FILE_SIZE_BYTES = 2_000_000; // 2 MB
const MAX_FILES_PER_SCAN = 500;
const SKIP_DIRS = new Set([
  "node_modules", ".git", "__pycache__", ".venv", "venv", "dist", ".next",
]);

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type Severity = "critical" | "high" | "medium" | "low" | "info";

interface OWASPRule {
  pattern: RegExp;
  description: string;
  severity: Severity;
  category: string;
  remediation: string;
}

interface Finding {
  file: string;
  line: number;
  severity: Severity;
  category: string;
  description: string;
  matchedText: string;
  remediation: string;
}

interface DepIssue {
  line?: number;
  package?: string;
  version?: string;
  severity: Severity;
  category: string;
  description: string;
  remediation: string;
}

// ---------------------------------------------------------------------------
// OWASP Rules — regex patterns mapped to categories
// ---------------------------------------------------------------------------

const RULES: OWASPRule[] = [
  // --- A01: Broken Access Control ---
  {
    pattern: /@app\.route\(.+\)\s*\ndef\s+\w+\(/gm,
    description: "Route handler without authentication decorator",
    severity: "high",
    category: "A01:2025 Broken Access Control",
    remediation: "Add @login_required or equivalent auth decorator to all route handlers.",
  },
  {
    pattern: /CORS\(\s*app\s*,?\s*origins?\s*=\s*['"]?\*['"]?/gi,
    description: "Permissive CORS allowing all origins",
    severity: "high",
    category: "A01:2025 Broken Access Control",
    remediation: "Restrict CORS to specific trusted origins instead of '*'.",
  },
  {
    pattern: /app\.use\(\s*cors\(\s*\)\s*\)/gi,
    description: "CORS enabled with no origin restrictions (Express/Node.js)",
    severity: "high",
    category: "A01:2025 Broken Access Control",
    remediation: "Pass an options object to cors() with a specific origin whitelist.",
  },

  // --- A02: Security Misconfiguration ---
  {
    pattern: /DEBUG\s*=\s*True/gi,
    description: "Debug mode enabled — may leak stack traces and config",
    severity: "critical",
    category: "A02:2025 Security Misconfiguration",
    remediation: "Set DEBUG=False in production. Use environment variables to control debug mode.",
  },
  {
    pattern: /(SECRET_KEY|API_KEY|PASSWORD|PRIVATE_KEY)\s*=\s*['"][^'"]{1,50}['"]/gi,
    description: "Hardcoded secret or API key in source code",
    severity: "critical",
    category: "A02:2025 Security Misconfiguration",
    remediation: "Move secrets to environment variables or a secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault).",
  },
  {
    pattern: /AllowedHosts\s*=\s*\[\s*['"]?\*['"]?\s*\]/gi,
    description: "AllowedHosts permits all hosts",
    severity: "medium",
    category: "A02:2025 Security Misconfiguration",
    remediation: "Restrict AllowedHosts to your known domain names.",
  },
  {
    pattern: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/gi,
    description: "TLS certificate verification disabled globally (Node.js)",
    severity: "critical",
    category: "A02:2025 Security Misconfiguration",
    remediation: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0. Use proper CA certificates.",
  },

  // --- A04: Cryptographic Failures ---
  {
    pattern: /hashlib\.(md5|sha1)\(/gi,
    description: "Use of weak hash algorithm (MD5 or SHA-1)",
    severity: "high",
    category: "A04:2025 Cryptographic Failures",
    remediation: "Use SHA-256 or stronger. For passwords, use bcrypt, scrypt, or argon2.",
  },
  {
    pattern: /createHash\(\s*['"](?:md5|sha1)['"]\s*\)/gi,
    description: "Use of weak hash algorithm in Node.js crypto (MD5 or SHA-1)",
    severity: "high",
    category: "A04:2025 Cryptographic Failures",
    remediation: "Use crypto.createHash('sha256') or stronger. For passwords, use bcrypt/scrypt.",
  },
  {
    pattern: /DES|Blowfish|RC4|RC2/gi,
    description: "Use of deprecated/weak encryption algorithm",
    severity: "high",
    category: "A04:2025 Cryptographic Failures",
    remediation: "Use AES-256-GCM or ChaCha20-Poly1305 for symmetric encryption.",
  },
  {
    pattern: /ssl\._create_unverified_context|verify\s*=\s*False|rejectUnauthorized\s*:\s*false/gi,
    description: "TLS/SSL certificate verification disabled",
    severity: "critical",
    category: "A04:2025 Cryptographic Failures",
    remediation: "Always verify TLS certificates. Remove verify=False / rejectUnauthorized: false.",
  },

  // --- A05: Injection ---
  {
    pattern: /(execute|cursor\.execute)\s*\(\s*[f'"].*(%s|\{)/gi,
    description: "Possible SQL injection via string formatting in query",
    severity: "critical",
    category: "A05:2025 Injection",
    remediation: "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = %s', (id,)).",
  },
  {
    pattern: /(execute|query)\s*\(\s*['"].*\+\s*\w+/gi,
    description: "SQL query built via string concatenation",
    severity: "critical",
    category: "A05:2025 Injection",
    remediation: "Use parameterized queries or an ORM instead of string concatenation.",
  },
  {
    pattern: /\$\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)/gi,
    description: "SQL query built with template literal interpolation",
    severity: "critical",
    category: "A05:2025 Injection",
    remediation: "Use parameterized queries with placeholders ($1, ?) instead of template literals.",
  },
  {
    pattern: /subprocess\.\w+\(.*shell\s*=\s*True/gi,
    description: "Subprocess call with shell=True — risk of command injection",
    severity: "critical",
    category: "A05:2025 Injection",
    remediation: "Use shell=False and pass arguments as a list: subprocess.run(['cmd', 'arg']).",
  },
  {
    pattern: /child_process\.(exec|execSync)\s*\(/gi,
    description: "Use of child_process.exec — risk of command injection (Node.js)",
    severity: "high",
    category: "A05:2025 Injection",
    remediation: "Use child_process.execFile() or spawn() with an args array instead of exec().",
  },
  {
    pattern: /\beval\s*\(/gi,
    description: "Use of eval() — arbitrary code execution risk",
    severity: "critical",
    category: "A05:2025 Injection",
    remediation: "Replace eval() with safe alternatives (JSON.parse, ast.literal_eval, etc.).",
  },
  {
    pattern: /\bnew Function\s*\(/gi,
    description: "Dynamic function creation via new Function() — similar to eval()",
    severity: "high",
    category: "A05:2025 Injection",
    remediation: "Avoid new Function(). Use structured approaches for dynamic behavior.",
  },
  {
    pattern: /innerHTML\s*=|\.html\s*\(|dangerouslySetInnerHTML/gi,
    description: "Direct HTML injection — potential XSS vulnerability",
    severity: "high",
    category: "A05:2025 Injection",
    remediation: "Use textContent/innerText, or sanitize with DOMPurify before setting innerHTML.",
  },

  // --- A07: Authentication Failures ---
  {
    pattern: /(password|passwd|pwd)\s*===?\s*['"]/gi,
    description: "Hardcoded password comparison — credential in source",
    severity: "critical",
    category: "A07:2025 Authentication Failures",
    remediation: "Use hashed password comparison with bcrypt.compare() or equivalent.",
  },
  {
    pattern: /jwt\.(decode|verify)\(.*(?:verify\s*=\s*False|algorithms\s*:\s*\[\s*\])/gi,
    description: "JWT decoded without proper signature verification",
    severity: "critical",
    category: "A07:2025 Authentication Failures",
    remediation: "Always verify JWT signatures: jwt.verify(token, secret, { algorithms: ['HS256'] }).",
  },

  // --- A09: Security Logging & Alerting Failures ---
  {
    pattern: /\bconsole\.log\s*\(.*(?:password|secret|token|key|api_key|apiKey)/gi,
    description: "Sensitive data logged via console.log()",
    severity: "high",
    category: "A09:2025 Security Logging & Alerting Failures",
    remediation: "Use structured logging with redaction. Never log secrets to stdout.",
  },
  {
    pattern: /\bprint\s*\(.*(?:password|secret|token|key)/gi,
    description: "Sensitive data logged via print() statement",
    severity: "high",
    category: "A09:2025 Security Logging & Alerting Failures",
    remediation: "Use structured logging with redaction. Never print secrets to stdout.",
  },

  // --- A10: Mishandling Exceptional Conditions ---
  {
    pattern: /except\s*:\s*\n\s*pass/gm,
    description: "Bare except with pass — errors silently swallowed",
    severity: "medium",
    category: "A10:2025 Mishandling Exceptional Conditions",
    remediation: "Catch specific exceptions and log them. Never silently swallow errors.",
  },
  {
    pattern: /except\s+Exception\s*(?:as\s+\w+)?\s*:\s*\n\s*(?:pass|\.\.\.)/gm,
    description: "Broad exception caught and ignored",
    severity: "medium",
    category: "A10:2025 Mishandling Exceptional Conditions",
    remediation: "Catch specific exceptions. Log the error and take appropriate recovery action.",
  },
  {
    pattern: /catch\s*\(\s*\w*\s*\)\s*\{\s*\}/gm,
    description: "Empty catch block — errors silently swallowed (JS/TS)",
    severity: "medium",
    category: "A10:2025 Mishandling Exceptional Conditions",
    remediation: "Log the error in catch blocks. Never silently swallow exceptions.",
  },
  {
    pattern: /catch\s*\(\s*\w*\s*\)\s*\{\s*\/\//gm,
    description: "Catch block with only a comment — error likely ignored",
    severity: "low",
    category: "A10:2025 Mishandling Exceptional Conditions",
    remediation: "At minimum, log the error. Consider whether the error should propagate.",
  },
  {
    pattern: /traceback\.print_exc\(\)|traceback\.format_exc\(\)/gi,
    description: "Stack trace potentially exposed to users",
    severity: "medium",
    category: "A10:2025 Mishandling Exceptional Conditions",
    remediation: "Log tracebacks internally. Return generic error messages to clients.",
  },
];

// ---------------------------------------------------------------------------
// Logging utility (OWASP A09 — structured, internal-only)
// ---------------------------------------------------------------------------

function log(level: string, message: string, data?: Record<string, unknown>): void {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    service: "owasp-checker-mcp",
    message,
    ...data,
  };
  process.stderr.write(JSON.stringify(entry) + "\n");
}

// ---------------------------------------------------------------------------
// Core scanning logic
// ---------------------------------------------------------------------------

function scanContent(content: string, filePath: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");

  for (const rule of RULES) {
    // Reset lastIndex for global regexes
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = rule.pattern.exec(content)) !== null) {
      const lineNum = content.slice(0, match.index).split("\n").length;
      const lineText = lineNum <= lines.length ? lines[lineNum - 1].trim() : "";

      findings.push({
        file: filePath,
        line: lineNum,
        severity: rule.severity,
        category: rule.category,
        description: rule.description,
        matchedText: lineText.slice(0, 120),
        remediation: rule.remediation,
      });
    }
  }

  return findings;
}

function readFileSafe(filePath: string): string | null {
  try {
    const stats = fs.statSync(filePath);
    if (!stats.isFile()) return null;
    if (stats.size > MAX_FILE_SIZE_BYTES) {
      log("warn", "Skipped large file", { file: filePath, bytes: stats.size });
      return null;
    }
    return fs.readFileSync(filePath, "utf-8");
  } catch (err) {
    log("error", "Failed to read file", {
      file: filePath,
      error: err instanceof Error ? err.message : String(err),
    });
    return null; // A10: fail closed
  }
}

/** Validate path doesn't contain traversal */
function validatePath(p: string): string {
  const normalized = path.normalize(p);
  const parts = normalized.split(path.sep);
  if (parts.includes("..")) {
    throw new Error("Path traversal ('..') is not allowed.");
  }
  return normalized;
}

/** Recursively collect files */
function collectFiles(dirPath: string, extensions: Set<string>, maxFiles: number): string[] {
  const results: string[] = [];

  function walk(dir: string): void {
    if (results.length >= maxFiles) return;

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (results.length >= maxFiles) return;

      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name);
        if (extensions.has(ext)) {
          results.push(path.join(dir, entry.name));
        }
      }
    }
  }

  walk(dirPath);
  return results.sort();
}

// ---------------------------------------------------------------------------
// MCP Server
// ---------------------------------------------------------------------------

const server = new McpServer({
  name: "owasp-checker-mcp-server",
  version: "1.0.0",
});

// --- Tool: owasp_scan_file ---

server.registerTool(
  "owasp_scan_file",
  {
    title: "Scan a Single File for OWASP Issues",
    description: `Scan a single source file for OWASP Top 10:2025 violations.

Checks for injection risks, hardcoded secrets, weak cryptography, missing
authentication, insecure configurations, and error handling issues. Supports
Python, JavaScript, TypeScript, Java, Ruby, Go, and PHP files.

Args:
  - file_path (string): Absolute or relative path to the file to scan

Returns:
  JSON object with 'file', 'findingsCount', and 'findings' array. Each finding
  includes file, line, severity, category, description, matchedText, and remediation.`,
    inputSchema: {
      file_path: z
        .string()
        .min(1, "File path cannot be empty")
        .max(500, "File path too long")
        .describe("Path to the file to scan (e.g., '/app/main.py')"),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ file_path }: { file_path: string }) => {
    log("info", "owasp_scan_file called", { file: file_path });

    const safePath = validatePath(file_path);
    const content = readFileSafe(safePath);

    if (content === null) {
      const result = JSON.stringify(
        { error: `Could not read file: ${safePath}`, hint: "Check that the file exists and is readable." },
        null, 2
      );
      return { content: [{ type: "text" as const, text: result }] };
    }

    const findings = scanContent(content, safePath);
    const result = JSON.stringify({ file: safePath, findingsCount: findings.length, findings }, null, 2);

    log("info", "Scan complete", { file: safePath, findings: findings.length });
    return { content: [{ type: "text" as const, text: result }] };
  }
);

// --- Tool: owasp_scan_directory ---

server.registerTool(
  "owasp_scan_directory",
  {
    title: "Scan a Directory for OWASP Issues",
    description: `Recursively scan all source files in a directory for OWASP Top 10:2025 violations.

Aggregates findings across all files and provides a summary by OWASP category
and severity level.

Args:
  - directory_path (string): Path to the directory to scan
  - extensions (string[], optional): File extensions to include (default: common code extensions)

Returns:
  JSON with 'directory', 'filesScanned', 'totalFindings', 'bySeverity', 'byCategory', and 'findings' array.`,
    inputSchema: {
      directory_path: z
        .string()
        .min(1)
        .max(500)
        .describe("Path to the directory to scan (e.g., '/app/src')"),
      extensions: z
        .array(z.string())
        .max(20)
        .optional()
        .describe("File extensions to include (e.g., ['.py', '.js']). Defaults to common code extensions."),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ directory_path, extensions }: { directory_path: string; extensions?: string[] }) => {
    log("info", "owasp_scan_directory called", { dir: directory_path });

    const safePath = validatePath(directory_path);

    if (!fs.existsSync(safePath) || !fs.statSync(safePath).isDirectory()) {
      const result = JSON.stringify(
        { error: `Directory not found: ${safePath}`, hint: "Check that the directory exists and is accessible." },
        null, 2
      );
      return { content: [{ type: "text" as const, text: result }] };
    }

    const allowedExt = extensions ? new Set(extensions) : SCAN_EXTENSIONS;
    const files = collectFiles(safePath, allowedExt, MAX_FILES_PER_SCAN);

    const allFindings: Finding[] = [];
    let filesScanned = 0;

    for (const filePath of files) {
      const content = readFileSafe(filePath);
      if (content === null) continue;
      allFindings.push(...scanContent(content, filePath));
      filesScanned++;
    }

    // Aggregate
    const bySeverity: Record<string, number> = {};
    const byCategory: Record<string, number> = {};
    for (const f of allFindings) {
      bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
      byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
    }

    const result = JSON.stringify({
      directory: safePath,
      filesScanned,
      totalFindings: allFindings.length,
      bySeverity,
      byCategory,
      findings: allFindings,
    }, null, 2);

    log("info", "Directory scan complete", { files: filesScanned, findings: allFindings.length });
    return { content: [{ type: "text" as const, text: result }] };
  }
);

// --- Tool: owasp_check_dependencies ---

server.registerTool(
  "owasp_check_dependencies",
  {
    title: "Check Dependencies for OWASP Supply Chain Issues",
    description: `Check a dependency manifest for OWASP A03 (Supply Chain) issues.

Identifies unpinned versions, wildcard ranges, URL-based installs, and missing lockfiles.
Supports requirements.txt (Python) and package.json (Node.js).

Args:
  - file_path (string): Path to requirements.txt or package.json

Returns:
  JSON with 'file', 'issuesCount', and 'issues' array.`,
    inputSchema: {
      file_path: z
        .string()
        .min(1)
        .max(500)
        .describe("Path to requirements.txt or package.json"),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ file_path }: { file_path: string }) => {
    log("info", "owasp_check_dependencies called", { file: file_path });

    const safePath = validatePath(file_path);
    const content = readFileSafe(safePath);

    if (content === null) {
      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({ error: `Could not read file: ${safePath}`, hint: "Check that the dependency file exists." }, null, 2),
        }],
      };
    }

    const issues: DepIssue[] = [];
    const fileName = path.basename(safePath);
    const A03 = "A03:2025 Software Supply Chain Failures";

    if (fileName === "requirements.txt") {
      const lines = content.trim().split("\n");
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith("#") || line.startsWith("-")) continue;

        if (!line.includes("==") && !line.includes(">=") && !line.includes("<=")) {
          issues.push({
            line: i + 1, severity: "medium", category: A03,
            description: `Unpinned dependency: ${line}`,
            remediation: `Pin to a specific version: ${line.split(">")[0].split("<")[0].trim()}==X.Y.Z`,
          });
        }
        if (line.startsWith("git+") || line.startsWith("http")) {
          issues.push({
            line: i + 1, severity: "high", category: A03,
            description: `Dependency from external URL: ${line.slice(0, 80)}`,
            remediation: "Use packages from PyPI with pinned versions. Verify source integrity.",
          });
        }
      }

      const lockPath = path.join(path.dirname(safePath), "requirements.lock");
      if (!fs.existsSync(lockPath)) {
        issues.push({
          line: 0, severity: "low", category: A03,
          description: "No lockfile found (requirements.lock)",
          remediation: "Generate a lockfile with pip-compile or pip freeze for reproducible builds.",
        });
      }
    } else if (fileName === "package.json") {
      let pkg: Record<string, unknown>;
      try {
        pkg = JSON.parse(content);
      } catch {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: "Invalid JSON in package.json", hint: "Fix the JSON syntax first." }, null, 2),
          }],
        };
      }

      for (const section of ["dependencies", "devDependencies"] as const) {
        const deps = (pkg[section] as Record<string, string> | undefined) ?? {};
        for (const [name, version] of Object.entries(deps)) {
          if (version.startsWith("*") || version === "latest") {
            issues.push({
              package: name, version, severity: "high", category: A03,
              description: `Wildcard/latest version for ${name}: ${version}`,
              remediation: `Pin ${name} to a specific semver range (e.g., ^1.2.3).`,
            });
          } else if (version.startsWith(">=") || version.startsWith(">")) {
            issues.push({
              package: name, version, severity: "medium", category: A03,
              description: `Open-ended version range for ${name}: ${version}`,
              remediation: "Use a caret range (^) or tilde (~) for bounded updates.",
            });
          }
        }
      }

      const lockPath = path.join(path.dirname(safePath), "package-lock.json");
      const yarnLock = path.join(path.dirname(safePath), "yarn.lock");
      if (!fs.existsSync(lockPath) && !fs.existsSync(yarnLock)) {
        issues.push({
          package: "N/A", severity: "medium", category: A03,
          description: "No lockfile found (package-lock.json or yarn.lock)",
          remediation: "Run 'npm install' or 'yarn install' to generate a lockfile.",
        });
      }
    } else {
      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({ error: `Unsupported dependency file: ${fileName}`, hint: "Supported: requirements.txt, package.json" }, null, 2),
        }],
      };
    }

    const result = JSON.stringify({ file: safePath, issuesCount: issues.length, issues }, null, 2);
    log("info", "Dependency check complete", { file: safePath, issues: issues.length });
    return { content: [{ type: "text" as const, text: result }] };
  }
);

// --- Tool: owasp_generate_report ---

server.registerTool(
  "owasp_generate_report",
  {
    title: "Generate OWASP Compliance Report",
    description: `Generate a Markdown compliance report from scan findings.

Organizes findings by OWASP category with severity, location, and
remediation guidance. Includes a summary table.

Args:
  - findings_json (string): JSON string of findings from a previous scan
  - project_name (string, optional): Name of the project (default: "Unnamed Project")

Returns:
  Markdown-formatted compliance report.`,
    inputSchema: {
      findings_json: z
        .string()
        .min(2, "Findings JSON cannot be empty")
        .describe("JSON output from owasp_scan_file or owasp_scan_directory"),
      project_name: z
        .string()
        .max(200)
        .default("Unnamed Project")
        .describe("Name of the project for the report header"),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ findings_json, project_name }: { findings_json: string; project_name: string }) => {
    log("info", "owasp_generate_report called", { project: project_name });

    let data: unknown;
    try {
      data = JSON.parse(findings_json);
    } catch {
      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({ error: "Invalid JSON in findings_json", hint: "Pass the raw JSON from a scan tool." }, null, 2),
        }],
      };
    }

    let findings: Finding[];
    if (Array.isArray(data)) {
      findings = data;
    } else if (data && typeof data === "object" && "findings" in data) {
      findings = (data as { findings: Finding[] }).findings;
    } else {
      return { content: [{ type: "text" as const, text: JSON.stringify({ error: "Unexpected data format." }, null, 2) }] };
    }

    const now = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
    const sevEmoji: Record<string, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };

    const lines: string[] = [
      "# OWASP Top 10:2025 Compliance Report",
      `**Project:** ${project_name}`,
      `**Generated:** ${now}`,
      `**Total Findings:** ${findings.length}`,
      "",
    ];

    if (findings.length === 0) {
      lines.push("✅ **No findings detected.** The scanned code passed all OWASP checks.");
      return { content: [{ type: "text" as const, text: lines.join("\n") }] };
    }

    // Group by category
    const byCat = new Map<string, Finding[]>();
    for (const f of findings) {
      const list = byCat.get(f.category) ?? [];
      list.push(f);
      byCat.set(f.category, list);
    }

    // Summary table
    lines.push("## Summary by Category\n");
    lines.push("| Category | Findings | Critical | High | Medium | Low |");
    lines.push("|----------|----------|----------|------|--------|-----|");

    for (const [cat, catFindings] of [...byCat.entries()].sort()) {
      const sc: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const f of catFindings) {
        if (f.severity in sc) sc[f.severity]++;
      }
      lines.push(`| ${cat} | ${catFindings.length} | ${sc.critical} | ${sc.high} | ${sc.medium} | ${sc.low} |`);
    }
    lines.push("");

    // Detail
    lines.push("## Detailed Findings\n");
    for (const [cat, catFindings] of [...byCat.entries()].sort()) {
      lines.push(`### ${cat}\n`);
      for (const f of catFindings) {
        const emoji = sevEmoji[f.severity] ?? "⚪";
        lines.push(`- ${emoji} **${f.severity.toUpperCase()}** — ${f.description}`);
        if (f.file) lines.push(`  - **File:** \`${f.file}\`` + (f.line ? ` (line ${f.line})` : ""));
        if (f.matchedText) lines.push(`  - **Code:** \`${f.matchedText.slice(0, 80)}\``);
        if (f.remediation) lines.push(`  - **Fix:** ${f.remediation}`);
        lines.push("");
      }
    }

    lines.push("---", `*Report generated by OWASP Checker MCP Server (Node.js) v1.0 — ${now}*`);

    const report = lines.join("\n");
    log("info", "Report generated", { lines: lines.length, findings: findings.length });
    return { content: [{ type: "text" as const, text: report }] };
  }
);

// ---------------------------------------------------------------------------
// Entry point — stdio transport (local only)
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  log("info", "Starting OWASP Checker MCP Server (Node.js, stdio transport)");
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  log("error", "Fatal startup error", { error: err instanceof Error ? err.message : String(err) });
  process.exit(1);
});
