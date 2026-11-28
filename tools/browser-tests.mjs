// Runs the tests in a real browser: starts the stand-in host, serves the repository beside it, opens
// test/browser/index.html and reads the results.
//
//     node tools/browser-tests.mjs
//
// It drives a browser that is already installed, through playwright-core. BAM_JS_BROWSER names the channel
// (chrome, msedge, chromium); without it, chrome is tried and then msedge.
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { serve } from '../test/support/serve.js';
import { StandInHost } from '../test/support/standin.js';

const MINIMUM_TESTS = 50;
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const channels = process.env.BAM_JS_BROWSER ? [process.env.BAM_JS_BROWSER] : ['chrome', 'msedge'];

async function launch() {
  const problems = [];
  for (const channel of channels) {
    try {
      return [channel, await chromium.launch({ channel, headless: true })];
    } catch (error) {
      problems.push(`${channel}: ${String(error.message).split('\n')[0]}`);
    }
  }
  throw new Error('No browser could be started.\n' + problems.join('\n'));
}

const server = await serve(new StandInHost({ admitEveryone: true }), { filesRoot: root });
let failed = true;
try {
  const [channel, browser] = await launch();
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(String(error)));
    await page.goto(server.origin + '/__files/test/browser/index.html');
    await page.waitForFunction(() => Array.isArray(window.bamJsResults), null, { timeout: 120000 });
    const results = await page.evaluate(() => window.bamJsResults);
    for (const result of results) {
      console.log((result.passed ? 'ok      ' : 'FAILED  ') + result.name + (result.passed ? '' : '\n' + result.error));
    }
    const failures = results.filter((result) => !result.passed).length;
    console.log(`\n${channel} ${browser.version()}: ${results.length} tests, ${results.length - failures} passed, ${failures} failed`);
    if (errors.length) console.error('page errors:\n' + errors.join('\n'));
    if (results.length < MINIMUM_TESTS) console.error(`FAILED: only ${results.length} tests ran; at least ${MINIMUM_TESTS} are expected`);
    failed = failures > 0 || errors.length > 0 || results.length < MINIMUM_TESTS;
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
process.exit(failed ? 1 : 0);
