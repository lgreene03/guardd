'use strict';

// The stand-in repository's tests, for the CI harness: they pass once the
// Linux checks' stand-in npm package is installed beside them.

const assert = require('node:assert/strict');

const pkg = require('guard-spike-standin/package.json');
assert.equal(pkg.name, 'guard-spike-standin');
console.log('stand-in tests passed');
