/**
 * v1.0.63 — receipts stay out of the next capture, and init help matches the file.
 */
import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bin = join(root, 'bin', 'agent-receipt.js');
const dirs = [];

after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function cli(cwd, args) {
  const r = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
  });
  return { code: r.status === null ? 1 : r.status, out: r.stdout || '', err: r.stderr || '' };
}

function repo() {
  const dir = mkdtempSync(join(tmpdir(), 'agent-receipt-1063-'));
  dirs.push(dir);
  git(dir, ['init']);
  git(dir, ['config', 'user.email', 'test@example.com']);
  git(dir, ['config', 'user.name', 'Test']);
  git(dir, ['config', 'commit.gpgsign', 'false']);
  writeFileSync(join(dir, 'README.md'), 'hello\n');
  git(dir, ['add', 'README.md']);
  git(dir, ['commit', '-m', 'initial']);
  return dir;
}

describe('v1.0.63 receipt store stays out of the next receipt', () => {
  it('init writes the store ignore and leaves redact commented', () => {
    const dir = repo();
    const init = cli(dir, ['init']);
    assert.equal(init.code, 0, init.out + init.err);
    const yml = readFileSync(join(dir, '.agent-receipt.yml'), 'utf8');
    assert.match(yml, /^  - \.agent-receipt\/\*\*$/m);
    assert.match(yml, /^# redact: true$/m);
    assert.match(yml, /^# failOn: high$/m);
    const help = cli(dir, ['help', 'init']);
    assert.equal(help.code, 0, help.err);
    assert.match(help.out, /stay commented until `init --org`/);
    assert.doesNotMatch(help.out, /with `redact: true`/);
  });

  it('a later uncommitted capture omits the previous receipt and setup notes', () => {
    const dir = repo();
    assert.equal(cli(dir, ['init']).code, 0);
    writeFileSync(join(dir, 'app.js'), 'export const n = 1;\n');
    const first = cli(dir, ['capture', '--uncommitted', '--agent', 'cursor', '--message', 'first']);
    assert.equal(first.code, 0, first.out + first.err);
    writeFileSync(join(dir, 'app.js'), 'export const n = 2;\n');
    const second = cli(dir, ['capture', '--uncommitted', '--agent', 'cursor', '--message', 'second']);
    assert.equal(second.code, 0, second.out + second.err);
    const receiptPath = second.out.split('\n').find((line) => line.includes('receipt-') && line.endsWith('.md'));
    const body = readFileSync(
      receiptPath ? receiptPath.replace(/^.*Wrote receipt: /, '').trim() : '',
      'utf8',
    );
    assert.match(body, /app\.js/);
    assert.equal(body.includes('SETUP.md'), false, body);
    assert.equal(body.includes('.agent-receipt/receipts/'), false, body);
  });

  it('still drops the store when an older config ignore list omits it', () => {
    const dir = repo();
    writeFileSync(
      join(dir, '.agent-receipt.yml'),
      ['outDir: .agent-receipt/receipts', 'ignore:', '  - node_modules/**', ''].join('\n'),
    );
    const first = cli(dir, ['capture', '--uncommitted', '--message', 'seed']);
    assert.equal(first.code, 0, first.out + first.err);
    writeFileSync(join(dir, 'app.js'), 'changed\n');
    const second = cli(dir, ['show']);
    assert.equal(second.code, 0, second.err);
    writeFileSync(join(dir, 'app.js'), 'changed again\n');
    const third = cli(dir, ['capture', '--uncommitted', '--message', 'again']);
    assert.equal(third.code, 0, third.out + third.err);
    const shown = cli(dir, ['show']);
    assert.equal(shown.code, 0, shown.err);
    const files = shown.out.split('## Files changed')[1].split('\n## ')[0];
    assert.match(files, /app\.js/);
    assert.equal(files.includes('.agent-receipt/'), false, files);
    assert.equal(files.includes('| `receipt-'), false, files);
  });
});

describe('v1.0.63 version', () => {
  it('package and changelog name 1.0.63', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    assert.equal(pkg.version, '1.0.64');
    const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
    assert.match(changelog, /## \[1\.0\.63\]/);
    assert.match(changelog, /GitHub Action runs the CLI from the ref/);
  });
});
