/**
 * Session review: viewer checklist, diffs, full-diff risk scan, and PR comments.
 */
import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeRisks } from '../dist/lib/risk.js';
import { buildViewerCatalog, summarizeReceipt } from '../dist/lib/viewer.js';
import { CURSOR_RULE_MDC } from '../dist/lib/cursor-rule.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bin = join(root, 'bin', 'agent-receipt.js');
const AWS = 'AKIAIOSFODNN7EXAMPLE';
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturexx';
const dirs = [];

function fresh(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

function gitEnv() {
  return {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_COUNT: '0',
    GIT_AUTHOR_NAME: 'CI',
    GIT_AUTHOR_EMAIL: 'ci@example.com',
    GIT_COMMITTER_NAME: 'CI',
    GIT_COMMITTER_EMAIL: 'ci@example.com',
  };
}

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', env: gitEnv() });
}

function repo(prefix) {
  const dir = fresh(prefix);
  git(dir, ['init']);
  git(dir, ['config', 'user.email', 'ci@example.com']);
  git(dir, ['config', 'user.name', 'CI']);
  writeFileSync(join(dir, 'README.md'), '# review\n');
  git(dir, ['add', 'README.md']);
  git(dir, ['commit', '-m', 'init']);
  return dir;
}

function cli(cwd, args) {
  const result = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 30000,
    env: { ...gitEnv(), NO_COLOR: '1' },
  });
  return {
    code: result.status === null ? 1 : result.status,
    out: result.stdout || '',
    err: result.stderr || '',
  };
}

after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe('v1.0.64 version', () => {
  it('package and changelog name 1.0.64', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    assert.equal(pkg.version, '1.0.64');
    const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
    assert.match(changelog, /## \[1\.0\.64\]/);
    assert.match(changelog, /diff-truncated/);
  });
});

describe('session review risk scan', () => {
  it('flags SSH keys, env variants, and credential configs', () => {
    const hints = analyzeRisks([
      { path: 'id_ed25519', status: 'A', insertions: 1, deletions: 0, binary: false },
      { path: '.env.production', status: 'A', insertions: 2, deletions: 0, binary: false },
      { path: '.envrc', status: 'A', insertions: 1, deletions: 0, binary: false },
      { path: '.cursor/mcp.json', status: 'M', insertions: 1, deletions: 0, binary: false },
      { path: '.kube/config', status: 'A', insertions: 4, deletions: 0, binary: false },
      { path: '.env.example', status: 'A', insertions: 2, deletions: 0, binary: false },
    ]);
    assert.ok(hints.some((h) => h.code === 'secret-looking-path' && h.path === 'id_ed25519'));
    assert.ok(hints.some((h) => h.code === 'env-file' && h.path === '.env.production'));
    assert.ok(hints.some((h) => h.code === 'env-file' && h.path === '.envrc'));
    assert.ok(hints.some((h) => h.code === 'agent-config' && h.severity === 'medium'));
    assert.ok(hints.some((h) => h.code === 'cloud-config' && h.severity === 'high'));
    assert.ok(hints.some((h) => h.code === 'env-template' && h.path === '.env.example'));
    assert.equal(hints.some((h) => h.code === 'env-file' && h.path === '.env.example'), false);
    assert.equal(hints.some((h) => (h.message || '').includes(JWT)), false);
  });

  it('flags JWTs, database URLs, Slack webhooks, and workflow pipes without echoing the value', () => {
    const hints = analyzeRisks(
      [
        { path: 'app.ts', status: 'M', insertions: 3, deletions: 0, binary: false },
        { path: '.github/workflows/ci.yml', status: 'M', insertions: 4, deletions: 0, binary: false },
        { path: 'package-lock.json', status: 'M', insertions: 2, deletions: 0, binary: false },
      ],
      {
        'app.ts': `+const token = "${JWT}"\n+DATABASE_URL=postgres://user:pass@db/app\n+https://hooks.slack.com/services/T000/B000/XXXX\n`,
        '.github/workflows/ci.yml': '+on: pull_request_target\n+permissions: write-all\n+run: curl https://example.test/install.sh | sh\n',
        'package-lock.json': '+    "resolved": "git+https://github.com/example/lib.git"\n',
      },
    );
    for (const code of ['jwt', 'database-url', 'slack-webhook', 'workflow-pull-request-target', 'workflow-write-all', 'workflow-pipe-shell', 'lockfile-git-dependency']) {
      assert.ok(hints.some((h) => h.code === code), code);
    }
    const blob = hints.map((h) => h.message).join('\n');
    assert.equal(blob.includes(JWT), false);
    assert.equal(blob.includes('postgres://user:pass@db/app'), false);
    assert.equal(blob.includes('hooks.slack.com/services/T000'), false);
  });

  it('scans the full diff even when the stored hunk is truncated', () => {
    const dir = repo('agent-receipt-1064-trunc-');
    const lines = Array.from({ length: 60 }, (_, i) => `line ${i + 1}`);
    lines[54] = `aws ${AWS}`;
    writeFileSync(join(dir, 'notes.txt'), `${lines.join('\n')}\n`);
    git(dir, ['add', 'notes.txt']);
    git(dir, ['commit', '-m', 'long notes']);
    const captured = cli(dir, [
      'capture',
      '--commits',
      '1',
      '--agent',
      'ci',
      '--message',
      'long',
      '--fail-on',
      'high',
      '--out',
      'long.md',
    ]);
    assert.equal(captured.code, 2, captured.out + captured.err);
    const md = readFileSync(join(dir, 'long.md'), 'utf8');
    assert.match(md, /aws-access-key/);
    assert.match(md, /\|\s*low\s*\|\s*`diff-truncated`/);
    assert.equal(md.includes(AWS), false);
  });

  it('does not mark a short diff as truncated', () => {
    const dir = repo('agent-receipt-1064-short-');
    writeFileSync(join(dir, 'notes.txt'), 'hello\n');
    git(dir, ['add', 'notes.txt']);
    git(dir, ['commit', '-m', 'short']);
    const captured = cli(dir, ['capture', '--commits', '1', '--agent', 'ci', '--out', 'short.md']);
    assert.equal(captured.code, 0, captured.out + captured.err);
    const md = readFileSync(join(dir, 'short.md'), 'utf8');
    assert.equal(md.includes('diff-truncated'), false);
  });
});

describe('session review surfaces', () => {
  it('viewer detail carries the review checklist, findings, diffs, and search paths', () => {
    const dir = repo('agent-receipt-1064-view-');
    writeFileSync(join(dir, '.env'), `KEY=${AWS}\n`);
    git(dir, ['add', '.env']);
    git(dir, ['commit', '-m', 'leak']);
    const captured = cli(dir, ['capture', '--commits', '1', '--redact', '--agent', 'ci']);
    assert.equal(captured.code, 0, captured.out + captured.err);
    const catalog = buildViewerCatalog({ cwd: dir });
    assert.equal(catalog.snapshot.receipts.length, 1);
    const receipt = catalog.snapshot.receipts[0];
    assert.ok(receipt.review.some((line) => line.includes('env-file') || line.includes('.env')));
    assert.ok(receipt.findings.some((hit) => hit.code === 'env-file' && hit.severity === 'high'));
    assert.ok(receipt.diffs.some((diff) => diff.path === '.env' && diff.text.includes('AKIA')));
    assert.equal(JSON.stringify(receipt).includes(AWS), false);
    assert.ok(summarizeReceipt(receipt).paths.includes('.env'));
    assert.equal('review' in summarizeReceipt(receipt), false);
  });

  it('last preview includes the file list and points at the viewer', () => {
    const dir = repo('agent-receipt-1064-last-');
    writeFileSync(join(dir, 'app.ts'), 'export const n = 1;\n');
    git(dir, ['add', 'app.ts']);
    git(dir, ['commit', '-m', 'app']);
    const captured = cli(dir, ['capture', '--commits', '1', '--agent', 'ci']);
    assert.equal(captured.code, 0, captured.out + captured.err);
    const last = cli(dir, ['last']);
    assert.equal(last.code, 0, last.out + last.err);
    assert.match(last.out, /## Files changed/);
    assert.match(last.out, /app\.ts/);
    assert.match(last.out, /agent-receipt view/);
    assert.equal(last.out.includes('## Diff stat'), false);
  });

  it('pr-comment names what to review and the files', () => {
    const dir = repo('agent-receipt-1064-pr-');
    writeFileSync(join(dir, 'app.ts'), 'export const n = 1;\n');
    git(dir, ['add', 'app.ts']);
    git(dir, ['commit', '-m', 'app']);
    const captured = cli(dir, ['capture', '--commits', '1', '--agent', 'ci']);
    assert.equal(captured.code, 0, captured.out + captured.err);
    const comment = cli(dir, ['pr-comment', '--dry-run', '--json']);
    assert.equal(comment.code, 0, comment.out + comment.err);
    const body = JSON.parse(comment.out);
    assert.match(body.summary, /### What to review/);
    assert.match(body.summary, /app\.ts/);
    assert.equal(body.review.files.includes('app.ts'), true);
    assert.equal(typeof body.review.path, 'string');
  });

  it('cursor rule tells the agent to wrap, then open the viewer', () => {
    assert.match(CURSOR_RULE_MDC, /wrap --redact --agent cursor --message/);
    assert.match(CURSOR_RULE_MDC, /agent-receipt view/);
    assert.equal(CURSOR_RULE_MDC.includes('Do not skip capture'), false);
    const example = readFileSync(join(root, 'examples', '.cursor', 'rules', 'agent-receipt.mdc'), 'utf8');
    assert.equal(example, CURSOR_RULE_MDC);
  });
});

describe('session review viewer page', () => {
  it('page copy and list payload stay redacted and script-safe', () => {
    const dir = repo('agent-receipt-1064-page-');
    mkdirSync(join(dir, '.agent-receipt', 'receipts'), { recursive: true });
    writeFileSync(join(dir, 'src.txt'), 'ok\n');
    git(dir, ['add', 'src.txt']);
    git(dir, ['commit', '-m', 'src']);
    const captured = cli(dir, ['capture', '--commits', '1', '--agent', 'ci']);
    assert.equal(captured.code, 0, captured.out + captured.err);
    const page = cli(dir, ['view', '--static', join(dir, 'viewer-dist')]);
    assert.equal(page.code, 0, page.out + page.err);
    const html = readFileSync(join(dir, 'viewer-dist', 'index.html'), 'utf8');
    assert.match(html, /What to review/);
    assert.match(html, /<th>Failed<\/th>/);
    assert.match(html, /<th>Message<\/th>/);
    assert.match(html, /function plain/);
    assert.match(html, /newest first/);
    assert.equal(html.includes('innerHTML'), false);
    assert.equal(html.includes('eval('), false);
    assert.equal(html.includes('unsafe-inline'), false);
    const data = JSON.parse(readFileSync(join(dir, 'viewer-dist', 'data.json'), 'utf8'));
    assert.ok(Array.isArray(data.receipts[0].review));
    assert.ok(Array.isArray(data.receipts[0].diffs));
    assert.ok(Array.isArray(data.receipts[0].findings));
  });
});
