import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { packEntry } from '../scripts/pack-check.js';

describe('pack-check reads npm pack JSON', () => {
  it('reads the npm 10 array shape and the npm 12 package-name object', () => {
    const files = [{ path: 'bin/agent-receipt.js' }, { path: 'dist/index.js' }];
    const arrayShape = [{ name: '@pramodreddyboddu/agent-receipt', files }];
    const objectShape = {
      '@pramodreddyboddu/agent-receipt': { name: '@pramodreddyboddu/agent-receipt', files },
    };
    assert.equal(packEntry(arrayShape, '@pramodreddyboddu/agent-receipt').files, files);
    assert.equal(packEntry(objectShape, '@pramodreddyboddu/agent-receipt').files, files);
  });
});
