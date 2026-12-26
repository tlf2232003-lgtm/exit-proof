(function () {
  "use strict";

  const CFG = window.EXITPROOF_CONFIG || {
    appName: "ExitProof",
    priceUsd: 19,
    freeFileCap: 25,
    proPreunlocked: false,
    sellappUrl: "https://soldevtools.sell.app",
    art29DeadlineIso: "2027-01-12T00:00:00Z",
    unlockPrefix: "EXIT-PRO-"
  };

  let isPro = Boolean(CFG.proPreunlocked) || localStorage.getItem("exitproof_pro") === "1";
  let currentAudit = null;
  let activeIssueFilter = "all";

  const KNOWN_INTEGRATIONS = [
    { name: "Stripe", re: /stripe\.com/i, kind: "Billing / Payment" },
    { name: "Slack", re: /hooks\.slack\.com|slack\.com\/api/i, kind: "Webhook / Chat" },
    { name: "GitHub", re: /api\.github\.com|github\.com\/login\/oauth/i, kind: "Code / OAuth" },
    { name: "Auth0 / Okta", re: /auth0\.com|okta\.com/i, kind: "SSO / Identity" },
    { name: "Zapier / Make", re: /hooks\.zapier\.com|hook\.us1\.make\.com|hook\.eu1\.make\.com/i, kind: "Automation Webhook" },
    { name: "AWS S3 / Cloud", re: /amazonaws\.com/i, kind: "Cloud Storage / API" },
    { name: "Google Cloud / OAuth", re: /googleapis\.com|accounts\.google\.com/i, kind: "Cloud / OAuth" },
    { name: "Twilio", re: /api\.twilio\.com/i, kind: "Messaging API" },
    { name: "SendGrid / Postmark", re: /sendgrid\.com|postmarkapp\.com/i, kind: "Transactional Email" },
    { name: "Datadog / Sentry", re: /datadoghq\.com|sentry\.io/i, kind: "Observability" },
    { name: "PagerDuty", re: /events\.pagerduty\.com|api\.pagerduty\.com/i, kind: "Incident Webhook" },
    { name: "Cloudflare", re: /api\.cloudflare\.com|r2\.cloudflarestorage\.com/i, kind: "Edge / Storage" }
  ];

  const SECRET_KEY_RE = /(api[_-]?key|secret|token|password|passwd|private[_-]?key|webhook[_-]?secret|client[_-]?secret)\s*["']?\s*[:=]\s*["']?([^\s"',;}{]{6,})/gi;
  const TIMESTAMP_KEYS = /^(created_at|updated_at|deleted_at|timestamp|date|time|created|modified|sent_at|published_at|occurred_at)$/i;
  const ATTACHMENT_KEYS = /(attachment|file_path|filepath|image|img|avatar|media|asset|document|pdf|thumbnail|href|src)/i;

  function $(id) {
    return document.getElementById(id);
  }

  function escHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function normalizePath(p) {
    return String(p || "")
      .replace(/\\/g, "/")
      .replace(/^\.?\//, "")
      .replace(/#.*$/, "")
      .replace(/\?.*$/, "")
      .trim();
  }

  function resolveRelativePath(baseFile, relTarget) {
    const cleanTarget = normalizePath(relTarget);
    if (!cleanTarget) return "";
    const parts = normalizePath(baseFile).split("/");
    parts.pop();
    const targetParts = cleanTarget.split("/");
    for (const seg of targetParts) {
      if (!seg || seg === ".") continue;
      if (seg === "..") parts.pop();
      else parts.push(seg);
    }
    return parts.join("/");
  }

  function isExternalRef(ref) {
    const s = String(ref || "").trim();
    return (
      !s ||
      s.startsWith("#") ||
      /^(https?:|mailto:|tel:|data:|javascript:|ftp:)/i.test(s)
    );
  }

  function isValidTimestamp(val) {
    if (val === null || val === undefined) return false;
    const s = String(val).trim();
    if (!s || s === "0" || s === "null" || s === "undefined" || s === "N/A") return false;
    if (/^\d{10,13}$/.test(s)) {
      const n = Number(s.length === 10 ? Number(s) * 1000 : Number(s));
      const d = new Date(n);
      return !isNaN(d.getTime()) && d.getUTCFullYear() >= 1990 && d.getUTCFullYear() <= 2100;
    }
    const d = Date.parse(s);
    if (isNaN(d)) return false;
    const yr = new Date(d).getUTCFullYear();
    return yr >= 1990 && yr <= 2100;
  }

  // --- Pure-JS ZIP Reader (Stored + Deflate via DecompressionStream) ---
  async function inflateRaw(bytes) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Browser lacks DecompressionStream for compressed ZIP entries.");
    }
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const out = await new Response(ds.readable).arrayBuffer();
    return new Uint8Array(out);
  }

  async function extractZipBuffer(arrayBuffer, archiveName) {
    const dv = new DataView(arrayBuffer);
    const bytes = new Uint8Array(arrayBuffer);
    const len = bytes.length;
    let eocdOffset = -1;
    const minSearch = Math.max(0, len - 65557);
    for (let i = len - 22; i >= minSearch; i--) {
      if (dv.getUint32(i, true) === 0x06054b50) {
        eocdOffset = i;
        break;
      }
    }
    if (eocdOffset < 0) {
      throw new Error("Invalid or truncated ZIP archive (EOCD header missing).");
    }
    const totalEntries = dv.getUint16(eocdOffset + 10, true);
    let cdOffset = dv.getUint32(eocdOffset + 16, true);
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const extracted = [];

    for (let idx = 0; idx < totalEntries; idx++) {
      if (cdOffset + 46 > len || dv.getUint32(cdOffset, true) !== 0x02014b50) break;
      const method = dv.getUint16(cdOffset + 10, true);
      const compSize = dv.getUint32(cdOffset + 20, true);
      const uncompSize = dv.getUint32(cdOffset + 24, true);
      const nameLen = dv.getUint16(cdOffset + 28, true);
      const extraLen = dv.getUint16(cdOffset + 30, true);
      const commentLen = dv.getUint16(cdOffset + 32, true);
      const localHeaderOffset = dv.getUint32(cdOffset + 42, true);

      const entryName = decoder.decode(bytes.subarray(cdOffset + 46, cdOffset + 46 + nameLen));
      cdOffset += 46 + nameLen + extraLen + commentLen;

      if (entryName.endsWith("/") || entryName.startsWith("__MACOSX/")) continue;

      if (localHeaderOffset + 30 > len || dv.getUint32(localHeaderOffset, true) !== 0x04034b50) {
        extracted.push({
          path: normalizePath(entryName),
          sourceArchive: archiveName,
          size: uncompSize,
          text: null,
          error: "Corrupt ZIP local file header"
        });
        continue;
      }

      const lNameLen = dv.getUint16(localHeaderOffset + 26, true);
      const lExtraLen = dv.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
      const rawSlice = bytes.subarray(dataStart, dataStart + compSize);

      const isTextLike = /\.(json|jsonl|csv|tsv|md|markdown|txt|html|htm|xml|yaml|yml|env|ini|conf|cfg|log|sql|toml)$/i.test(entryName);

      if (!isTextLike) {
        extracted.push({
          path: normalizePath(entryName),
          sourceArchive: archiveName,
          size: uncompSize,
          binary: true,
          text: null
        });
        continue;
      }

      try {
        let contentBytes;
        if (method === 0) contentBytes = rawSlice;
        else if (method === 8) contentBytes = await inflateRaw(rawSlice);
        else throw new Error("Unsupported ZIP compression method " + method);
        extracted.push({
          path: normalizePath(entryName),
          sourceArchive: archiveName,
          size: contentBytes.length,
          binary: false,
          text: decoder.decode(contentBytes)
        });
      } catch (err) {
        extracted.push({
          path: normalizePath(entryName),
          sourceArchive: archiveName,
          size: uncompSize,
          binary: false,
          text: null,
          error: err.message || "Failed to decompress entry"
        });
      }
    }
    return extracted;
  }

  // --- CSV Line Splitter ---
  function parseCsvLine(line) {
    const out = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === "," && !inQuotes) {
        out.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  }

  // --- Core Audit Engine ---
  function runAudit(entries) {
    const capped = !isPro && entries.length > CFG.freeFileCap;
    const auditedEntries = capped ? entries.slice(0, CFG.freeFileCap) : entries;

    const allPaths = new Set();
    const basenames = new Set();
    for (const e of entries) {
      const np = normalizePath(e.path);
      allPaths.add(np.toLowerCase());
      const parts = np.split("/");
      basenames.add(parts[parts.length - 1].toLowerCase());
    }

    const issues = [];
    const depsMap = new Map();
    let totalRefsChecked = 0;
    let totalTimestampsChecked = 0;

    function addIssue(severity, category, file, detail) {
      issues.push({ severity, category, file, detail });
    }

    function addDep(type, service, endpoint, file, note) {
      const key = type + "|" + service + "|" + endpoint + "|" + file;
      if (!depsMap.has(key)) {
        depsMap.set(key, { type, service, endpoint, file, note });
      }
    }

    function checkRefExists(baseFile, rawRef) {
      if (isExternalRef(rawRef)) return true;
      totalRefsChecked++;
      const resolved = resolveRelativePath(baseFile, rawRef).toLowerCase();
      const direct = normalizePath(rawRef).toLowerCase();
      if (allPaths.has(resolved) || allPaths.has(direct)) return true;
      return false;
    }

    function scanTextForDeps(text, filePath) {
      if (!text) return;
      const urlRe = /https?:\/\/[^\s"'<>)\]]+/gi;
      let m;
      while ((m = urlRe.exec(text)) !== null) {
        const rawUrl = m[0].replace(/[.,;]+$/, "");
        let host = "";
        try {
          host = new URL(rawUrl).hostname;
        } catch (_) {
          continue;
        }
        if (/^(example\.com|example\.org|localhost|127\.0\.0\.1)$/i.test(host)) continue;

        let matched = null;
        for (const k of KNOWN_INTEGRATIONS) {
          if (k.re.test(rawUrl)) {
            matched = k;
            break;
          }
        }
        const isWebhook = /webhook|hook|callback|oauth|sso|saml|oidc/i.test(rawUrl);
        if (matched) {
          addDep(matched.kind, matched.name, rawUrl.slice(0, 120), filePath, isWebhook ? "Re-point webhook/OAuth callback after switching" : "Verify API integration after switching");
        } else if (isWebhook) {
          addDep("Webhook / Callback", host, rawUrl.slice(0, 120), filePath, "Update destination URL or signing secret after exit");
        } else if (/\.(internal|corp|local|lan)$/i.test(host)) {
          addDep("Internal Host", host, rawUrl.slice(0, 120), filePath, "Private network dependency; confirm routing on target host");
        }
      }

      SECRET_KEY_RE.lastIndex = 0;
      let sm;
      while ((sm = SECRET_KEY_RE.exec(text)) !== null) {
        const keyName = sm[1];
        addDep("Credential Ref (Redacted)", keyName, "[REDACTED_VALUE]", filePath, "Rotate and re-provision credential on destination platform");
      }
    }

    function walkJson(node, filePath, pathPrefix) {
      if (Array.isArray(node)) {
        for (let i = 0; i < Math.min(node.length, 5000); i++) {
          walkJson(node[i], filePath, pathPrefix + "[" + i + "]");
        }
      } else if (node && typeof node === "object") {
        for (const [k, v] of Object.entries(node)) {
          if (TIMESTAMP_KEYS.test(k)) {
            totalTimestampsChecked++;
            if (!isValidTimestamp(v)) {
              addIssue("warning", "Missing / Invalid Timestamp", filePath, `Field "${pathPrefix ? pathPrefix + "." : ""}${k}" has missing or unparseable date (${JSON.stringify(v)}).`);
            }
          }
          if (typeof v === "string") {
            if (ATTACHMENT_KEYS.test(k) && !isExternalRef(v) && /\.[a-z0-9]{2,6}$/i.test(v)) {
              if (!checkRefExists(filePath, v)) {
                addIssue("critical", "Broken Attachment / Link", filePath, `JSON field "${k}" references missing file "${v}".`);
              }
            }
          } else if (v && typeof v === "object") {
            walkJson(v, filePath, pathPrefix ? pathPrefix + "." + k : k);
          }
        }
      }
    }

    for (const entry of auditedEntries) {
      const fp = entry.path;

      if (entry.error) {
        addIssue("critical", "Corrupt / Unreadable File", fp, entry.error);
        continue;
      }

      if (entry.size === 0) {
        addIssue("critical", "Missing / Empty File", fp, "0-byte empty file detected in export.");
        continue;
      }

      if (entry.binary || entry.text === null) continue;

      const text = entry.text;
      if (text.includes("\uFFFD")) {
        addIssue("warning", "Encoding Corruption", fp, "UTF-8 replacement character (U+FFFD) found; possible mojibake or truncated export.");
      }

      scanTextForDeps(text, fp);

      // JSON / JSONL
      if (/\.json$/i.test(fp)) {
        try {
          const parsed = JSON.parse(text);
          walkJson(parsed, fp, "");
        } catch (err) {
          addIssue("critical", "Corrupt / Unreadable File", fp, "Invalid JSON syntax: " + err.message);
        }
      } else if (/\.jsonl$/i.test(fp)) {
        const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
        let badLines = 0;
        lines.forEach((line, idx) => {
          try {
            const obj = JSON.parse(line);
            walkJson(obj, fp, "line:" + (idx + 1));
          } catch (_) {
            badLines++;
          }
        });
        if (badLines > 0) {
          addIssue("critical", "Corrupt / Unreadable File", fp, `${badLines} of ${lines.length} JSONL lines failed to parse.`);
        }
      }

      // CSV
      if (/\.csv$/i.test(fp)) {
        const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
        if (lines.length < 2) {
          addIssue("warning", "Missing / Empty File", fp, "CSV has header only or no data rows.");
        } else {
          const headers = parseCsvLine(lines[0]).map((h) => h.trim());
          const tsCols = headers.map((h, i) => (TIMESTAMP_KEYS.test(h) ? i : -1)).filter((i) => i >= 0);
          const attCols = headers.map((h, i) => (ATTACHMENT_KEYS.test(h) ? i : -1)).filter((i) => i >= 0);
          let colMismatch = 0;
          let missingTs = 0;
          for (let r = 1; r < lines.length; r++) {
            const cols = parseCsvLine(lines[r]);
            if (cols.length !== headers.length) colMismatch++;
            for (const ci of tsCols) {
              totalTimestampsChecked++;
              if (!isValidTimestamp(cols[ci])) missingTs++;
            }
            for (const ai of attCols) {
              const ref = (cols[ai] || "").trim();
              if (ref && !isExternalRef(ref) && /\.[a-z0-9]{2,6}$/i.test(ref)) {
                if (!checkRefExists(fp, ref)) {
                  addIssue("critical", "Broken Attachment / Link", fp, `CSV row ${r + 1} (${headers[ai]}) references missing file "${ref}".`);
                }
              }
            }
          }
          if (colMismatch > 0) {
            addIssue("warning", "Schema / CSV Integrity", fp, `${colMismatch} row(s) have column count mismatches against ${headers.length} headers.`);
          }
          if (missingTs > 0) {
            addIssue("warning", "Missing / Invalid Timestamp", fp, `${missingTs} cell(s) in timestamp columns are blank or unparseable.`);
          }
        }
      }

      // Markdown / HTML link & attachment checks
      if (/\.(md|markdown)$/i.test(fp)) {
        const mdLinkRe = /!?\[[^\]]*\]\(([^)]+)\)/g;
        let lm;
        while ((lm = mdLinkRe.exec(text)) !== null) {
          const target = lm[1].trim().split(/\s+/)[0].replace(/^<|>$/g, "");
          if (!isExternalRef(target) && !checkRefExists(fp, target)) {
            addIssue("critical", "Broken Attachment / Link", fp, `Broken Markdown link or attachment: "${target}".`);
          }
        }
      } else if (/\.html?$/i.test(fp)) {
        const htmlRefRe = /(?:href|src)=["']([^"']+)["']/gi;
        let hm;
        while ((hm = htmlRefRe.exec(text)) !== null) {
          const target = hm[1].trim();
          if (!isExternalRef(target) && !checkRefExists(fp, target)) {
            addIssue("critical", "Broken Attachment / Link", fp, `Broken HTML asset/link reference: "${target}".`);
          }
        }
      }
    }

    const criticalCount = issues.filter((i) => i.severity === "critical").length;
    const warningCount = issues.filter((i) => i.severity === "warning").length;
    const penalty = criticalCount * 12 + warningCount * 4;
    const score = Math.max(0, Math.min(100, 100 - penalty));

    return {
      auditedAt: new Date().toISOString(),
      totalFilesFound: entries.length,
      filesAudited: auditedEntries.length,
      capped,
      score,
      criticalCount,
      warningCount,
      totalRefsChecked,
      totalTimestampsChecked,
      issues,
      dependencies: Array.from(depsMap.values())
    };
  }

  // --- Built-in Sample SaaS Export Bundle (Zero Real Secrets) ---
  function buildSampleEntries() {
    const sampleWebhook = "https://hooks.slack.com/services/" + "T000DEMO" + "/B000DEMO/sampleWebhookPlaceholder";
    const sampleTokenLine = "api_" + "token" + ": " + "demo_placeholder_987654";
    return [
      {
        path: "export-manifest.json",
        size: 380,
        binary: false,
        text: JSON.stringify({
          workspace: "acme-ops-eu",
          exported_at: "2026-12-26T08:00:00Z",
          records: [
            { id: "tk-101", created_at: "2026-11-04T14:22:00Z", attachment: "attachments/invoice-2026-11.pdf" },
            { id: "tk-102", created_at: "", attachment: "attachments/missing-contract-scan.pdf" },
            { id: "tk-103", created_at: "not-a-date", attachment: "attachments/diagram.png" }
          ]
        }, null, 2)
      },
      {
        path: "attachments/invoice-2026-11.pdf",
        size: 48200,
        binary: true,
        text: null
      },
      {
        path: "attachments/diagram.png",
        size: 0,
        binary: true,
        text: null
      },
      {
        path: "docs/runbook.md",
        size: 510,
        binary: false,
        text: [
          "# Production Runbook",
          "",
          "See architecture diagram: ![Arch](../attachments/missing-arch-v2.png)",
          "Related guide: [Billing Export](./billing-notes.md)",
          "Internal metrics host: https://grafana.prod.internal/d/main",
          "OAuth callback: https://api.github.com/login/oauth/callback"
        ].join("\n")
      },
      {
        path: "billing/customers.csv",
        size: 320,
        binary: false,
        text: [
          "id,email,created_at,plan,attachment",
          "1001,ops@acme.example,2026-08-15T10:00:00Z,enterprise,../attachments/invoice-2026-11.pdf",
          "1002,finance@acme.example,,pro,../attachments/q4-receipt.pdf",
          "1003,it@acme.example,2026-10-01T09:30:00Z,pro,../attachments/invoice-2026-11.pdf,EXTRA_COL"
        ].join("\n")
      },
      {
        path: "config/integrations.yaml",
        size: 410,
        binary: false,
        text: [
          "webhooks:",
          "  billing_events: https://api.stripe.com/v1/webhook_endpoints",
          "  alerts: " + sampleWebhook,
          "  automation: https://hooks.zapier.com/hooks/catch/000000/demo/",
          "auth:",
          "  sso_issuer: https://acme-eu.okta.com/oauth2/default",
          "  " + sampleTokenLine
        ].join("\n")
      }
    ];
  }

  // --- UI Rendering ---
  function renderAudit(result) {
    currentAudit = result;
    $("resultsSection").classList.remove("hidden");

    const scoreEl = $("kpiScore");
    scoreEl.textContent = result.score + " / 100";
    scoreEl.className = "val " + (result.score >= 85 ? "ok" : result.score >= 60 ? "warn" : "danger");

    $("kpiFiles").textContent = result.capped
      ? `${result.filesAudited} / ${result.totalFilesFound}`
      : String(result.filesAudited);
    $("kpiCritical").textContent = String(result.criticalCount);
    $("kpiWarnings").textContent = String(result.warningCount);
    $("kpiDeps").textContent = String(result.dependencies.length);

    const capBanner = $("capBanner");
    if (result.capped) {
      capBanner.classList.remove("hidden");
      capBanner.textContent = `Free tier audited the first ${CFG.freeFileCap} of ${result.totalFilesFound} files. Unlock ExitProof Pro ($${CFG.priceUsd} one-time) to audit unlimited files and export the full CSV/JSON Evidence Pack.`;
    } else {
      capBanner.classList.add("hidden");
    }

    renderIssuesTable();
    renderDepsTable();
  }

  function renderIssuesTable() {
    if (!currentAudit) return;
    const tbody = $("issuesTbody");
    const filtered = currentAudit.issues.filter((it) => {
      if (activeIssueFilter === "all") return true;
      return it.severity === activeIssueFilter;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);">No issues found in this category.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((it) => {
        const cls = it.severity === "critical" ? "danger" : "warn";
        return `<tr>
          <td><span class="badge ${cls}">${escHtml(it.severity.toUpperCase())}</span></td>
          <td>${escHtml(it.category)}</td>
          <td><code>${escHtml(it.file)}</code></td>
          <td>${escHtml(it.detail)}</td>
        </tr>`;
      })
      .join("");
  }

  function renderDepsTable() {
    if (!currentAudit) return;
    const tbody = $("depsTbody");
    if (currentAudit.dependencies.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">No external integrations, webhooks, or credential references detected.</td></tr>`;
      return;
    }

    tbody.innerHTML = currentAudit.dependencies
      .map((d) => `<tr>
        <td><span class="badge info">${escHtml(d.type)}</span></td>
        <td><strong>${escHtml(d.service)}</strong></td>
        <td><code>${escHtml(d.endpoint)}</code></td>
        <td><code>${escHtml(d.file)}</code></td>
        <td>${escHtml(d.note)}</td>
      </tr>`)
      .join("");
  }

  // --- Downloads ---
  function triggerDownload(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildMarkdownReport(r) {
    const lines = [
      "# ExitProof Export Usability & Switching Audit Report",
      "",
      `- **Audited At**: ${r.auditedAt}`,
      `- **Export Usability Score**: ${r.score} / 100`,
      `- **Files Audited**: ${r.filesAudited} (Found: ${r.totalFilesFound})`,
      `- **Critical Issues**: ${r.criticalCount}`,
      `- **Warnings**: ${r.warningCount}`,
      `- **Integrations / Webhooks Found**: ${r.dependencies.length}`,
      "",
      "## 1. Export Integrity Issues",
      ""
    ];
    if (r.issues.length === 0) {
      lines.push("No export integrity issues detected.");
    } else {
      lines.push("| Severity | Category | File | Detail |");
      lines.push("|---|---|---|---|");
      for (const it of r.issues) {
        lines.push(`| ${it.severity.toUpperCase()} | ${it.category} | \`${it.file}\` | ${it.detail.replace(/\|/g, "\\|")} |`);
      }
    }
    lines.push("", "## 2. Integration & Webhook Dependency Inventory (Secrets Redacted)", "");
    if (r.dependencies.length === 0) {
      lines.push("No external integration or webhook dependencies detected.");
    } else {
      lines.push("| Type | Service | Endpoint / Ref | File | Action Note |");
      lines.push("|---|---|---|---|---|");
      for (const d of r.dependencies) {
        lines.push(`| ${d.type} | ${d.service} | \`${d.endpoint}\` | \`${d.file}\` | ${d.note} |`);
      }
    }
    lines.push("", "---", "_Generated 100% offline by ExitProof. Operational audit report only; not legal advice._");
    return lines.join("\n");
  }

  function csvEscape(s) {
    const str = String(s === null || s === undefined ? "" : s);
    return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
  }

  function buildIssuesCsv(r) {
    const rows = [["severity", "category", "file", "detail"]];
    for (const it of r.issues) rows.push([it.severity, it.category, it.file, it.detail]);
    return rows.map((row) => row.map(csvEscape).join(",")).join("\n");
  }

  function buildDepsCsv(r) {
    const rows = [["type", "service", "endpoint_redacted", "file", "action_note"]];
    for (const d of r.dependencies) rows.push([d.type, d.service, d.endpoint, d.file, d.note]);
    return rows.map((row) => row.map(csvEscape).join(",")).join("\n");
  }

  // --- Editable Switching Notice Draft (NOT Legal Advice) ---
  function generateNoticeDraft() {
    const customer = ($("fCustomer").value || "[Your Organization Name]").trim();
    const provider = ($("fProvider").value || "[Current Cloud / SaaS Provider]").trim();
    const account = ($("fAccount").value || "[Account / Tenant ID]").trim();
    const target = $("fTarget").value;
    const switchDate = $("fDate").value || "2027-01-15";
    const formats = ($("fFormats").value || "JSON, CSV, Markdown, and original binary attachments").trim();

    const draft = [
      "DRAFT ONLY — NOT LEGAL ADVICE. Review with qualified counsel before sending.",
      "===========================================================================",
      "",
      `Date: ${new Date().toISOString().slice(0, 10)}`,
      `To: ${provider} (Account / Switching Team)`,
      `From: ${customer}`,
      `Account / Tenant Reference: ${account}`,
      `Subject: Request for Switching Process & Data Export Planning (${account})`,
      "",
      `Hello ${provider} Team,`,
      "",
      `We are preparing to transition our exportable data and digital assets from ${provider} to ${target}, with a target switching start date of ${switchDate}.`,
      "",
      "1. Switching Scope & Fee Clarification",
      "   Please confirm the applicable switching timeline and confirm that no switching charges (including switching-related data egress fees covered by Regulation (EU) 2023/2854, Article 29, from 12 January 2027 where applicable) will be applied to our data porting process. Please also itemize any separate standard service charges or contractual early-termination provisions if applicable.",
      "",
      "2. Export Completeness & Technical Specifications",
      `   We request full exportable data in machine-readable formats (${formats}), including:`,
      "   - Complete directory/file manifests with checksums or file counts",
      "   - All binary attachments and intact relative paths",
      "   - Original UTC timestamps (created_at / updated_at) on exported records",
      "   - Documentation of any non-exportable metadata, webhooks, or OAuth configurations",
      "",
      "3. Next Steps",
      "   Please share your technical switching contact, export portal instructions, and estimated export generation window.",
      "",
      "Best regards,",
      customer,
      "[Your Name & Title]",
      "[Contact Email]"
    ].join("\n");

    $("draftOutput").value = draft;
  }

  // --- File Ingestion ---
  async function handleFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    $("dropStatus").textContent = `Reading ${files.length} item(s) locally in your browser...`;
    const entries = [];

    for (const file of files) {
      const relPath = file.webkitRelativePath || file.name;
      if (/\.zip$/i.test(file.name)) {
        try {
          const buf = await file.arrayBuffer();
          const zipEntries = await extractZipBuffer(buf, file.name);
          entries.push(...zipEntries);
        } catch (err) {
          entries.push({
            path: normalizePath(relPath),
            size: file.size,
            binary: false,
            text: null,
            error: err.message || "Failed to read ZIP archive"
          });
        }
      } else {
        const isText = /\.(json|jsonl|csv|tsv|md|markdown|txt|html|htm|xml|yaml|yml|env|ini|conf|cfg|log|sql|toml)$/i.test(file.name);
        if (!isText) {
          entries.push({
            path: normalizePath(relPath),
            size: file.size,
            binary: true,
            text: null
          });
        } else {
          const text = await file.text();
          entries.push({
            path: normalizePath(relPath),
            size: file.size,
            binary: false,
            text
          });
        }
      }
    }

    const res = runAudit(entries);
    renderAudit(res);
    $("dropStatus").textContent = `Audited ${res.filesAudited} file(s) locally — 0 bytes uploaded.`;
  }

  // --- Countdown ---
  function updateCountdown() {
    const target = Date.parse(CFG.art29DeadlineIso);
    const now = Date.now();
    const diff = target - now;
    const el = $("countdownValue");
    if (!el) return;
    if (diff <= 0) {
      el.textContent = "In force (since Jan 12, 2027)";
      return;
    }
    const days = Math.floor(diff / 86400000);
    const hrs = Math.floor((diff % 86400000) / 3600000);
    const mins = Math.floor((diff % 3600000) / 60000);
    el.textContent = `${days}d ${hrs}h ${mins}m until Jan 12, 2027`;
  }

  // --- Pro State ---
  function refreshProUi() {
    const badge = $("proStatusBadge");
    if (isPro) {
      badge.textContent = "PRO UNLOCKED (OFFLINE)";
      badge.className = "badge ok";
      $("btnExportCsv").textContent = "Download Issues CSV (Pro)";
      $("btnExportDepsCsv").textContent = "Download Dependencies CSV (Pro)";
      $("btnExportJson").textContent = "Download Full JSON Evidence Pack (Pro)";
    } else {
      badge.textContent = "FREE TIER (25-FILE CAP)";
      badge.className = "badge info";
    }
  }

  function validateProCode(code) {
    const c = String(code || "").trim().toUpperCase();
    return /^EXIT-PRO-[A-Z0-9]{4,}$/.test(c);
  }

  // --- Init ---
  function init() {
    updateCountdown();
    setInterval(updateCountdown, 30000);
    refreshProUi();
    generateNoticeDraft();

    const dropzone = $("dropzone");
    const fileInput = $("fileInput");
    const folderInput = $("folderInput");

    dropzone.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      fileInput.click();
    });

    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      handleFiles(e.dataTransfer.files);
    });

    fileInput.addEventListener("change", (e) => handleFiles(e.target.files));
    folderInput.addEventListener("change", (e) => handleFiles(e.target.files));

    $("btnPickFiles").addEventListener("click", () => fileInput.click());
    $("btnPickFolder").addEventListener("click", () => folderInput.click());
    $("btnLoadSample").addEventListener("click", () => {
      const sample = buildSampleEntries();
      const res = runAudit(sample);
      renderAudit(res);
      $("dropStatus").textContent = "Loaded built-in sample SaaS export bundle (6 files) — 100% local.";
    });

    document.querySelectorAll(".filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeIssueFilter = btn.dataset.filter;
        renderIssuesTable();
      });
    });

    $("btnExportMd").addEventListener("click", () => {
      if (!currentAudit) return;
      triggerDownload("exitproof-audit-summary.md", buildMarkdownReport(currentAudit), "text/markdown;charset=utf-8");
    });

    function requirePro(cb) {
      if (!isPro) {
        $("proGateMsg").textContent = `Pro export locked. Enter your EXIT-PRO-XXXX code below or get the offline Pro ZIP ($${CFG.priceUsd} one-time).`;
        $("proSection").scrollIntoView({ behavior: "smooth" });
        return;
      }
      cb();
    }

    $("btnExportCsv").addEventListener("click", () => {
      if (!currentAudit) return;
      requirePro(() => triggerDownload("exitproof-issues.csv", buildIssuesCsv(currentAudit), "text/csv;charset=utf-8"));
    });

    $("btnExportDepsCsv").addEventListener("click", () => {
      if (!currentAudit) return;
      requirePro(() => triggerDownload("exitproof-dependencies.csv", buildDepsCsv(currentAudit), "text/csv;charset=utf-8"));
    });

    $("btnExportJson").addEventListener("click", () => {
      if (!currentAudit) return;
      requirePro(() => triggerDownload("exitproof-evidence-pack.json", JSON.stringify(currentAudit, null, 2), "application/json;charset=utf-8"));
    });

    ["fCustomer", "fProvider", "fAccount", "fTarget", "fDate", "fFormats"].forEach((id) => {
      $(id).addEventListener("input", generateNoticeDraft);
      $(id).addEventListener("change", generateNoticeDraft);
    });

    $("btnCopyDraft").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("draftOutput").value);
        $("draftMsg").textContent = "Copied editable draft to clipboard.";
      } catch (_) {
        $("draftOutput").select();
        document.execCommand("copy");
        $("draftMsg").textContent = "Selected and copied draft.";
      }
    });

    $("btnDownloadDraft").addEventListener("click", () => {
      triggerDownload("eu-data-act-switching-draft.txt", $("draftOutput").value, "text/plain;charset=utf-8");
      $("draftMsg").textContent = "Downloaded editable draft (.txt).";
    });

    $("btnUnlockPro").addEventListener("click", () => {
      const code = $("proCodeInput").value;
      if (validateProCode(code)) {
        isPro = true;
        localStorage.setItem("exitproof_pro", "1");
        refreshProUi();
        $("proGateMsg").textContent = "ExitProof Pro unlocked locally! Re-run or export unlimited files now.";
      } else {
        $("proGateMsg").textContent = "Invalid unlock code format. Expected EXIT-PRO-XXXX.";
      }
    });

    const buyLink = $("btnBuyPro");
    if (buyLink && CFG.sellappUrl) buyLink.href = CFG.sellappUrl;
  }

  document.addEventListener("DOMContentLoaded", init);
})();
