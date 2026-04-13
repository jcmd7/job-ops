#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const BASELINE_PATH = path.join(ROOT, "scripts", "security-check-baseline.json");
const MAX_FILE_BYTES = 512 * 1024;
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "coverage"]);
const SCAN_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".sh", ".yml", ".yaml"]);

const informationalPatterns = [
  { key: "eval", regex: /\beval\s*\(/g },
  { key: "new_function", regex: /new\s+Function\s*\(/g },
  { key: "obfuscated_charcode", regex: /String\.fromCharCode\s*\(/g },
  { key: "child_process_import", regex: /from\s+["']node:child_process["']/g },
];

const criticalPatterns = [
  { key: "curl_pipe", regex: /curl\s+[^\n]*\|\s*(bash|sh)/g },
  { key: "wget_pipe", regex: /wget\s+[^\n]*\|\s*(bash|sh)/g },
  { key: "base64_decode_exec", regex: /base64\s+-d[\s\S]{0,120}(bash|sh|node)/g },
];

function walk(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) {
      if (entry.name !== ".env.example") continue;
    }

    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full, files);
      continue;
    }

    if (!SCAN_EXTENSIONS.has(path.extname(entry.name))) continue;
    const stat = fs.statSync(full);
    if (stat.size > MAX_FILE_BYTES) continue;
    files.push(full);
  }

  return files;
}

function runPatternScan(files, patterns, severity) {
  const findings = [];

  for (const file of files) {
    const text = fs.readFileSync(file, "utf8");
    for (const pattern of patterns) {
      const count = (text.match(pattern.regex) || []).length;
      if (count === 0) continue;
      findings.push({
        severity,
        file: path.relative(ROOT, file),
        pattern: pattern.key,
        count,
      });
    }
  }

  return findings.sort((a, b) => {
    const byFile = a.file.localeCompare(b.file);
    if (byFile !== 0) return byFile;
    return a.pattern.localeCompare(b.pattern);
  });
}

function scanLockfile() {
  const lockfilePath = path.join(ROOT, "package-lock.json");
  if (!fs.existsSync(lockfilePath)) return [];

  const lock = JSON.parse(fs.readFileSync(lockfilePath, "utf8"));
  const findings = [];

  for (const [pkgPath, pkg] of Object.entries(lock.packages || {})) {
    if (!pkgPath || !pkg || !pkg.hasInstallScript) continue;
    findings.push({ packagePath: pkgPath, issue: "install_script" });
  }

  return findings.sort((a, b) => a.packagePath.localeCompare(b.packagePath));
}

function loadBaseline() {
  if (!fs.existsSync(BASELINE_PATH)) {
    return { informationalFindings: [], lockfileInstallScriptPackages: [] };
  }

  const parsed = JSON.parse(fs.readFileSync(BASELINE_PATH, "utf8"));
  return {
    informationalFindings: parsed.informationalFindings || [],
    lockfileInstallScriptPackages: parsed.lockfileInstallScriptPackages || [],
  };
}

function toInfoKey(finding) {
  return `${finding.file}|${finding.pattern}`;
}

const baseline = loadBaseline();
const files = walk(ROOT);
const informationalFindings = runPatternScan(files, informationalPatterns, "info");
const criticalFindings = runPatternScan(files, criticalPatterns, "critical");
const lockfileFindings = scanLockfile();

const allowedInfo = new Set(baseline.informationalFindings.map(toInfoKey));
const allowedInstallScripts = new Set(baseline.lockfileInstallScriptPackages);

const unexpectedInformationalFindings = informationalFindings.filter(
  (finding) => !allowedInfo.has(toInfoKey(finding)),
);

const unexpectedInstallScriptPackages = lockfileFindings.filter(
  (finding) => !allowedInstallScripts.has(finding.packagePath),
);

const report = {
  ok:
    criticalFindings.length === 0 &&
    unexpectedInformationalFindings.length === 0 &&
    unexpectedInstallScriptPackages.length === 0,
  summary: {
    criticalFindings: criticalFindings.length,
    informationalFindings: informationalFindings.length,
    unexpectedInformationalFindings: unexpectedInformationalFindings.length,
    lockfileInstallScriptPackages: lockfileFindings.length,
    unexpectedInstallScriptPackages: unexpectedInstallScriptPackages.length,
  },
  criticalFindings,
  informationalFindings,
  unexpectedInformationalFindings,
  lockfileFindings,
  unexpectedInstallScriptPackages,
  baselinePath: path.relative(ROOT, BASELINE_PATH),
};

console.log(JSON.stringify(report, null, 2));

if (!report.ok) {
  process.exitCode = 1;
}
