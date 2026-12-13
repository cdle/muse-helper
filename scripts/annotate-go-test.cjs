'use strict';

const fs = require('node:fs');
const readline = require('node:readline');

// Workflow command message escaping matches actions/toolkit's escapeData.
function escapeMessage(value) {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

async function main() {
  const [filename, exitCode] = process.argv.slice(2);
  if (!filename || !/^\d+$/.test(exitCode ?? '')) {
    throw new Error('usage: annotate-go-test.cjs <jsonl-file> <go-exit-code>');
  }
  const outputs = new Map();
  const failures = new Map();
  const counts = {pass: 0, skip: 0};
  let rawTail = '';
  const lines = readline.createInterface({input: fs.createReadStream(filename), crlfDelay: Infinity});
  for await (const line of lines) {
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      // go build errors and toolchain failures may appear outside JSON events.
      rawTail = (rawTail + line + '\n').slice(-2000);
      continue;
    }
    if (!event || typeof event !== 'object') continue;
    const building = event.Action === 'build-output' || event.Action === 'build-fail';
    const packageName = building ? event.ImportPath : event.Package;
    if (typeof packageName !== 'string') continue;
    const test = typeof event.Test === 'string' ? event.Test : '';
    const key = JSON.stringify([building ? 'build' : 'test', packageName, test]);
    if (typeof event.Output === 'string') {
      outputs.set(key, ((outputs.get(key) ?? '') + event.Output).slice(-2000));
    }
    if (event.Action === 'fail' || event.Action === 'build-fail') {
      failures.set(key, `${packageName}${building ? ' (build)' : test ? ' / ' + test : ' (package)'}`);
    } else if (!test && (event.Action === 'pass' || event.Action === 'skip')) {
      counts[event.Action]++;
    }
  }
  if (Number(exitCode) === 0) {
    console.log(`Native Go tests passed: ${counts.pass} packages passed, ${counts.skip} packages skipped.`);
    return;
  }
  for (const [key, name] of failures) {
    const detail = (outputs.get(key) ?? '').trim();
    console.log('::error title=Native Go test failed::' + escapeMessage(name + (detail ? '\n' + detail : '')));
  }
  if (failures.size === 0) {
    console.log('::error title=Native Go test failed::' + escapeMessage(
      `go test exited with status ${exitCode}; no JSON fail event was emitted. See logs/native-test.jsonl.` +
      (rawTail ? '\n' + rawTail.trim() : '')
    ));
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
