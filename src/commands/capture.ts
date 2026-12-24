import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  isGitRepo,
  getBranch,
  getHead,
  getRemoteUrl,
  resolveRange,
  getChangedFiles,
  getFileDiffSummary,
  getCommitLog,
  getWorkingTreeFiles,
  getWorkingTreeDiff,
  isDirty,
  type FileStat,
} from '../lib/git.js';
import {
  analyzeRisks,
  applyRiskAllowlist,
  summarizeRisks,
  meetsFailOn,
  type FailOnThreshold,
  type RiskSummary,
} from '../lib/risk.js';
import { loadConfig, ensureOutDir } from '../lib/config.js';
import { filterIgnored } from '../lib/ignore.js';
import { isLocalKeyMaterialPath, loadKeys, signIfKeys } from '../lib/sign.js';
import {
  formatMarkdown,
  formatJson,
  defaultReceiptFilename,
  type ReceiptData,
} from '../lib/receipt.js';
import { updateIndexOnCapture } from '../lib/receipt-index.js';
import { prepareRedactedBody } from '../lib/redact.js';
import { appendHashFooter, extractEmbeddedHash, verifyMarkdown } from '../lib/hash.js';
import {
  newLinkId,
  validateAgentLabel,
  validateLegacySession,
  validateLinkLabel,
  validateStoredId,
  validateStoredParent,
} from '../lib/link.js';
import { recordAuditEvent } from '../lib/audit.js';
import { VERSION } from '../lib/version.js';
import { color } from '../lib/color.js';
import {
  emitLine,
  failOnReason,
  finalizeGate,
  printGate,
  riskToGate,
} from '../lib/gate.js';
import { autoPruneGateFields, maybeAutoPrune, type AutoPruneResult } from '../lib/auto-prune.js';
import { loadToolCallSection, toolCallCrossCheck, type ToolCallSection } from '../lib/adapters/tool-calls.js';
import {
  evaluateActivePolicy,
  policyGateFields,
  receiptDisplayPath,
  stampPolicySection,
  type PolicyGateResult,
} from '../lib/policy.js';

/**
 * Receipt noise plus the local store. `.agent-receipt/**` is always dropped,
 * even when an older config ignore list does not name it, so a later capture
 * does not copy receipts, the audit log, or key paths forward.
 */
function receiptIgnore(cfg: { ignore: string[]; outDir: string }): string[] {
  const patterns = [...cfg.ignore];
  if (!patterns.includes('.agent-receipt/**')) patterns.push('.agent-receipt/**');
  const out = cfg.outDir.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  if (out && out !== '.agent-receipt' && !out.startsWith('.agent-receipt/')) {
    const glob = `${out}/**`;
    if (!patterns.includes(glob)) patterns.push(glob);
  }
  return patterns;
}

export interface CaptureOptions {
  since?: string;
  /** Summarize changes vs a base branch/ref (e.g. main); shows commits ahead. */
  base?: string;
  commits?: number;
  message?: string;
  agent?: string;
  session?: string;
  /** Link id (`r-` + 16 hex). Written only when linking is active. */
  id?: string;
  /** Parent receipt id or sha256. */
  parent?: string;
  /** Host label. Omitted unless the caller resolved one. */
  host?: string;
  out?: string;
  full?: boolean;
  json?: boolean;
  diffStat?: boolean;
  topRisks?: number;
  /** Exit 2 after writing if max severity meets this threshold. */
  failOn?: FailOnThreshold;
  /**
   * Snapshot the dirty working tree (staged + unstaged + untracked) instead of
   * a commit range. Labeled **uncommitted** on the receipt.
   */
  uncommitted?: boolean;
  /** Mask high/secret findings in the written Markdown for safer sharing. */
  redact?: boolean;
  /** Send human progress to stderr (stdout reserved for a JSON gate). */
  quiet?: boolean;
  /**
   * Print one CI gate object on stdout. Implies quiet.
   * `json: true` still only means "also write the companion receipt .json"
   * unless this is set (the CLI sets both for `capture --json`).
   */
  emitGate?: boolean;
  /**
   * Append `.agent-receipt/audit.jsonl`. Default `capture`.
   * `false` when wrap records its own event. `watch` when watch is the
   * user-facing command (one line, not a second capture line).
   */
  audit?: false | 'capture' | 'watch';
  /**
   * After a successful write, sign the receipt when local keys exist.
   * Set by CLI `--sign` or config `sign: true` (`--no-sign` forces this off).
   * Missing keys print a tip and leave the file unsigned. That does not exit 2.
   */
  sign?: boolean;
  /**
   * After this command's audit line, run trusted prune when retention is
   * enabled. Wrap leaves this unset and calls `maybeAutoPrune` itself after
   * the wrap audit line (this capture is invoked with `audit: false`).
   * A broken chain warns and does not change the capture exit code.
   * A fail-on match (exit 2) skips prune (`pruneReason: failed-run`).
   * Off by default. Not a daemon.
   */
  autoPrune?: boolean;
  /** Agent transcript. A missing or unparseable file warns and omits the section. */
  transcript?: string;
  /** Adapter name. Defaults from `--agent` when that name is known. */
  adapter?: string;
  /**
   * Repeatable `--policy-pack` (builtin name or file). Union with config
   * `policyPacks`, flags first. Empty means only the config list applies.
   */
  policyPacks?: string[];
}

export interface CaptureResult {
  path: string;
  riskSum: RiskSummary;
  failedOn: boolean;
  uncommitted: boolean;
  /** One-line TL;DR from the written receipt (pre-redaction summary when redacted). */
  tldr: string;
  redacted: boolean;
  ignored: number;
  jsonPath: string | null;
  sha256: string | null;
  /** Why the gate failed, when it did. Null when the run passed the gate. */
  reason: string | null;
  policyPacks?: string[];
  policyPackHits?: PolicyGateResult['policyPackHits'];
  policyDenied?: boolean;
}

export function cmdCapture(cwd: string, opts: CaptureOptions): CaptureResult {
  if (!isGitRepo(cwd)) {
    throw new Error(
      'Not a git repository. Run inside a git repo, or pass --cwd <path> to one.',
    );
  }

  const cfg = loadConfig(cwd);
  const agent = validateAgentLabel(opts.agent ?? cfg.defaultAgent);
  if (opts.session) validateLegacySession(opts.session);
  if (opts.parent) validateStoredParent(opts.parent);
  if (opts.host) validateLinkLabel('host', opts.host);
  if (opts.id) validateStoredId(opts.id);
  const commitsN = opts.commits ?? cfg.defaultCommits;
  const full = opts.full ?? cfg.fullDiffs;
  const uncommitted = Boolean(opts.uncommitted);

  let files: FileStat[];
  let diffs: Record<string, string> = {};
  /** Full diffs for risk scanning. The receipt body may store a truncated copy. */
  let scanDiffs: Record<string, string> = {};
  let commits: string[] = [];
  let rangeLabel: string;
  let base: string;
  let ignored: FileStat[] = [];

  if (uncommitted && (opts.base || opts.since)) {
    throw new Error(
      'Cannot combine --uncommitted with --base / --since.\n' +
        'Omit --uncommitted to capture commits vs a base, or omit --base/--since for a dirty-tree snapshot.',
    );
  }

  let commitsAhead: number | undefined;

  if (uncommitted) {
    if (!isDirty(cwd)) {
      throw new Error(
        'Working tree is clean — nothing uncommitted to capture.\n' +
          'Make edits / stage files, or omit --uncommitted to capture commits.',
      );
    }
    const allFiles = getWorkingTreeFiles(cwd).filter((f) => !isLocalKeyMaterialPath(f.path));
    const filtered = filterIgnored(allFiles, receiptIgnore(cfg));
    files = filtered.kept;
    ignored = filtered.ignored;
    rangeLabel = 'uncommitted (working tree)';
    base = 'uncommitted';
    commits = [];
    for (const f of files) {
      if (f.binary) {
        diffs[f.path] = '(binary file — content omitted)';
        continue;
      }
      const scanned = getWorkingTreeDiff(cwd, f.path, true);
      scanDiffs[f.path] = scanned;
      diffs[f.path] = full ? scanned : getWorkingTreeDiff(cwd, f.path, false);
    }
  } else {
    const range = resolveRange(cwd, {
      since: opts.since,
      commits: commitsN,
      base: opts.base,
    });
    const allFiles = getChangedFiles(cwd, range.base, range.head).filter(
      (f) => !isLocalKeyMaterialPath(f.path),
    );
    const filtered = filterIgnored(allFiles, receiptIgnore(cfg));
    files = filtered.kept;
    ignored = filtered.ignored;
    rangeLabel = range.label;
    base = range.base;
    commitsAhead = range.commitsAhead;
    commits = getCommitLog(cwd, range.base, range.head);
    for (const f of files) {
      if (f.binary) {
        diffs[f.path] = '(binary file — content omitted)';
        continue;
      }
      const scanned = getFileDiffSummary(cwd, range.base, range.head, f.path, true);
      scanDiffs[f.path] = scanned;
      diffs[f.path] = full ? scanned : getFileDiffSummary(cwd, range.base, range.head, f.path, false);
    }
  }

  const risks = analyzeRisks(files, scanDiffs, cfg.riskAllowlist);
  if (!full) {
    const truncated: typeof risks = [];
    for (const f of files) {
      if (f.binary) continue;
      const stored = diffs[f.path] ?? '';
      const scanned = scanDiffs[f.path] ?? '';
      if (stored && scanned && stored !== scanned) {
        truncated.push({
          severity: 'low',
          code: 'diff-truncated',
          message: `Stored diff is truncated; risk scan used the full diff: ${f.path}`,
          path: f.path,
        });
      }
    }
    risks.push(...applyRiskAllowlist(truncated, cfg.riskAllowlist));
  }
  let toolCalls: ToolCallSection | undefined;
  if (opts.transcript) {
    const loaded = loadToolCallSection({
      cwd,
      transcript: opts.transcript,
      adapter: opts.adapter,
      agent,
    });
    if (!loaded.ok) {
      console.error(`warning: ${loaded.reason}; receipt has no tool-call section`);
    } else {
      toolCalls = loaded.section;
      risks.push(...toolCallCrossCheck(files.map((file) => file.path), toolCalls.events, resolve(cwd)));
    }
  }
  const riskSum = summarizeRisks(risks);
  const riskFailed = Boolean(opts.failOn && meetsFailOn(riskSum.maxSeverity, opts.failOn));

  const data: ReceiptData = {
    version: VERSION,
    timestamp: new Date().toISOString(),
    branch: getBranch(cwd),
    head: getHead(cwd),
    remote: getRemoteUrl(cwd),
    rangeLabel,
    base,
    agent,
    id:
      opts.id ??
      (opts.session || opts.parent || opts.host ? newLinkId() : undefined),
    session: opts.session,
    parent: opts.parent,
    host: opts.host,
    message: opts.message,
    commits,
    files,
    diffs,
    risks,
    cwd: resolve(cwd),
    uncommitted,
    toolCalls,
  };

  let markdown = formatMarkdown(data, {
    full,
    diffStat: opts.diffStat,
    topRisks: opts.topRisks,
  });
  const redacted = Boolean(opts.redact);
  if (redacted) {
    // Keep an opted-in host on the local receipt. share / export mask it.
    markdown = appendHashFooter(prepareRedactedBody(markdown, { maskHost: false }));
  }
  let outPath: string;
  if (opts.out) {
    outPath = resolve(cwd, opts.out);
    mkdirSync(dirname(outPath), { recursive: true });
  } else {
    const dir = ensureOutDir(cwd, cfg.outDir);
    outPath = join(dir, defaultReceiptFilename());
  }

  let signing = false;
  if (opts.sign) {
    try {
      loadKeys(cwd);
      signing = true;
    } catch {
      signing = false;
    }
  }
  const policy = evaluateActivePolicy(cwd, opts.policyPacks, [
    {
      receipt: receiptDisplayPath(cwd, outPath),
      markdown,
      bytes: Buffer.byteLength(markdown, 'utf8'),
      unsigned: !signing,
    },
  ]);
  if (policy) markdown = stampPolicySection(markdown, policy.policyPackHits);
  const failedOn = riskFailed || Boolean(policy?.policyDenied);
  const reasonParts: string[] = [];
  if (riskFailed) reasonParts.push(failOnReason(opts.failOn, riskSum.maxSeverity));
  if (policy?.reason) reasonParts.push(policy.reason);
  const reason = reasonParts.length ? reasonParts.join('; ') : null;

  const quiet = Boolean(opts.quiet || opts.emitGate);
  const say = (line: string) => emitLine(quiet, line);

  // TL;DR from the (possibly redacted) receipt blockquote
  const tldrMatch = markdown.match(/> \*\*TL;DR\*\*\s+(.+)/);
  const tldr =
    tldrMatch?.[1]?.trim() ||
    `${agent || 'agent'} · ${data.files.length} files · range ${rangeLabel}`;

  writeFileSync(outPath, markdown, 'utf8');

  let jsonPath: string | null = null;
  if (opts.json) {
    jsonPath = outPath.replace(/\.md$/i, '') + '.json';
    writeFileSync(
      jsonPath,
      JSON.stringify(
        formatJson(
          data,
          markdown,
          failedOn,
          policy ? { hits: policy.policyPackHits, denied: policy.policyDenied } : null,
        ),
        null,
        2,
      ) + '\n',
      'utf8',
    );
    say(color.dim(`Wrote JSON:    ${jsonPath}`));
  }

  const ins = files.reduce((a, f) => a + f.insertions, 0);
  const del = files.reduce((a, f) => a + f.deletions, 0);

  try {
    const indexed = updateIndexOnCapture(cwd, {
      outPath,
      timestamp: data.timestamp,
      agent: data.agent,
      message: data.message,
      head: data.head,
      branch: data.branch,
      uncommitted,
      failedOn,
      files: files.length,
      insertions: ins,
      deletions: del,
      risks,
      markdown,
    });
    if (!indexed && opts.out) {
      say(
        color.dim(
          '  (index unchanged: --out path is outside outDir, so history/newest stay on outDir receipts)',
        ),
      );
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    say(color.dim(`  (index update skipped: ${msg})`));
  }

  say(color.green('✓') + ` Wrote receipt: ${outPath}`);
  const scope = uncommitted ? 'uncommitted' : rangeLabel;
  say(
    `  ${files.length} file(s), +${ins}/−${del}, ${risks.length} risk hint(s)` +
      (riskSum.maxSeverity ? ` [max: ${riskSum.maxSeverity}]` : '') +
      `, range ${scope}`,
  );
  if (typeof commitsAhead === 'number' && (opts.base || opts.since)) {
    say(
      `  ${commitsAhead} commit(s) ahead` +
        (opts.base || opts.since ? ` of ${opts.base || opts.since}` : ''),
    );
  }
  if (uncommitted) {
    say(color.yellow('  ⚠ Snapshot is uncommitted (working tree, not HEAD).'));
  }
  if (redacted) {
    say(color.yellow('  ⚠ Receipt redacted — high/secret findings masked.'));
  }
  if (data.id || data.session || data.parent || data.host) {
    const bits = [
      data.id ? `id ${data.id}` : '',
      data.session ? `session ${data.session}` : '',
      data.parent ? `parent ${data.parent}` : '',
      data.host ? `host ${data.host}` : '',
    ].filter(Boolean);
    say(color.dim(`  link: ${bits.join(' ')}`));
  }
  if (ignored.length) {
    say(
      color.dim(
        `  ignored ${ignored.length} path(s) via config ignore globs (noise)`,
      ),
    );
  }
  if (cfg.riskAllowlist.length) {
    say(
      color.dim(
        `  riskAllowlist active (${cfg.riskAllowlist.length} rule(s))`,
      ),
    );
  }
  if (riskSum.high > 0) {
    say(
      color.yellow(
        `  ⚠ ${riskSum.high} high-severity risk hint(s) — review before trusting this session.`,
      ),
    );
  }

  if (riskFailed && opts.failOn) {
    console.error(
      color.red('✗') +
        ` fail-on ${opts.failOn}: max severity is ${riskSum.maxSeverity}` +
        ` (${riskSum.high}H/${riskSum.medium}M/${riskSum.low}L) — receipt written, exiting 2`,
    );
  }
  if (policy?.policyDenied && policy.reason) {
    console.error(color.red('✗') + ` ${policy.reason} — receipt written, exiting 2`);
  }

  const sha256 = extractEmbeddedHash(markdown);
  const verified = verifyMarkdown(markdown).ok;
  let autoPruneResult: AutoPruneResult | undefined;
  if (opts.sign && sha256) {
    const signed = signIfKeys(cwd, outPath, sha256);
    if (signed.signed) {
      say(color.green('✓') + ` signed ${signed.fingerprint ?? ''}`);
      if (signed.sigPath) say(color.dim(`  sig: ${signed.sigPath}`));
    } else if (signed.tip) {
      say(color.dim(`  ${signed.tip}`));
    }
  }
  if (opts.audit !== false) {
    const exitCode = failedOn ? 2 : 0;
    recordAuditEvent(cwd, {
      event: opts.audit === 'watch' ? 'watch' : 'capture',
      path: outPath,
      sha256,
      agent,
      redacted,
      verified,
      failedOn,
      exitCode,
    });
    if (opts.autoPrune) {
      autoPruneResult = maybeAutoPrune(cwd, {
        enabled: true,
        json: quiet,
        failedRun: failedOn,
      });
    }
  }
  if (opts.emitGate) {
    printGate(
      finalizeGate({
        command: 'capture',
        verified: null,
        failedOn,
        failOn: opts.failOn ?? null,
        redacted,
        uncommitted,
        path: outPath,
        jsonPath,
        htmlPath: null,
        markdownPath: null,
        tldr,
        sha256,
        risk: riskToGate(riskSum),
        ignored: ignored.length,
        trailingIgnored: null,
        reason,
        ...autoPruneGateFields(autoPruneResult),
        ...policyGateFields(policy),
      }),
    );
  }

  return {
    path: outPath,
    riskSum,
    failedOn,
    uncommitted,
    tldr,
    redacted,
    ignored: ignored.length,
    jsonPath,
    sha256,
    reason,
    ...policyGateFields(policy),
  };
}
