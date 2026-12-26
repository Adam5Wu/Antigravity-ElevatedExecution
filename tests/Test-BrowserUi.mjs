/**
 * Real Headless Chromium end-to-end UI workflow suite for Elevated Execution (`elevated-exec`).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  launchBrowser,
  resolveChromiumExecutable,
  runWithFailureArtifacts,
  shouldFailOnMissingBrowser,
} from '../shared/test/headlessBrowser.mjs';
import {
  parseSuiteArgs,
  createSuiteRunner,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrowserUi.mjs');
const { withBroker } = await createWithBroker(opts.repoRoot);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const SKIP_MARKER = '__TESTKIT_SKIP__:';

runCase('A5-BROWSER-01', 'Full Elevated Execution side-pane workflows in Headless Chromium', async () => {
  const browserExe = resolveChromiumExecutable();
  if (!browserExe) {
    if (shouldFailOnMissingBrowser()) {
      assert.fail('No Chromium/Chrome/Edge executable available in CI.');
    }
    throw new Error(`${SKIP_MARKER}No local Chromium/Chrome/Edge executable available.`);
  }

  const openArchiveCalls = [];
  const fakeVerifyAuth = async (targetPath) => {
    if (String(targetPath).includes('trusted.ps1')) return 'CN=Verified Broker Test';
    return 'Unsigned';
  };

  await withBroker(
    {
      stub: {
        sendClick1Deadline: true,
        click1DelayMs: 25,
        delayExitMs: 12000,
      },
      brokerOpts: {
        verifyAuthenticode: fakeVerifyAuth,
        openArchiveDir: (dir) => {
          openArchiveCalls.push(dir);
        },
        reminderIntervalMs: 80,
      },
    },
    async (ctx) => {
      const baseUrl = `http://127.0.0.1:${ctx.broker.webPort}/?token=${encodeURIComponent(ctx.uiToken)}`;
      let browser;
      let page;
      try {
        browser = await launchBrowser({ executablePath: browserExe, viewport: { width: 420, height: 800 } });
        page = await browser.newPage();

        await runWithFailureArtifacts(page, 'ee-browser-ui', async () => {
          // 1. Idle state load, theme sync, zero overflow, POST-only tokenized /api/*
          await page.goto(baseUrl);
          await page.waitFor(
            () => document.getElementById('summary-badge')?.textContent?.trim() === 'Idle',
            { message: 'initial Idle badge' },
          );
          assert.equal(await page.isVisible('#empty-state'), true);
          assert.equal(await page.isVisible('#active-card'), false);
          await page.assertNoHorizontalOverflow();

          await page.dispatchHostMessage({
            type: 'theme-change',
            payload: { cssVariables: { '--background': '#1b1b1b', '--foreground': '#eaeaea' } },
          });
          await page.waitFor(() => document.documentElement.dataset.theme === 'dark', { message: 'dark theme sync' });
          await page.dispatchHostMessage({
            type: 'theme-change',
            payload: { cssVariables: { '--background': '#fafafa', '--foreground': '#222222' } },
          });
          await page.waitFor(() => document.documentElement.dataset.theme === 'light', { message: 'light theme sync' });

          const apiReqs = page.networkRequests.filter((r) => new URL(r.url).pathname.startsWith('/api/'));
          assert.ok(apiReqs.length >= 1, 'Expected /api/state or /api/stream call');
          assert.ok(apiReqs.every((r) => r.method === 'POST'), 'All /api/* requests must be POST');
          assert.ok(
            apiReqs.every((r) => {
              const hdrs = Object.fromEntries(
                Object.entries(r.requestHeaders || {}).map(([k, v]) => [k.toLowerCase(), v]),
              );
              return hdrs['x-sidecar-token'] === ctx.uiToken;
            }),
            'All /api/* requests must include X-Sidecar-Token',
          );

          // 2. Settings drawer: presets, save, and reload persistence
          await page.click('#btn-settings');
          await page.waitForSelector('#settings-drawer', { visible: true });
          await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="60"]');
          await page.click('.preset-btn[data-target="input-reminder-interval"][data-val="300"]');
          assert.equal(await page.getValue('#input-click1-timeout'), '60');
          assert.equal(await page.getValue('#input-reminder-interval'), '300');
          await page.click('#btn-save-config');
          await page.waitFor(
            () => (document.getElementById('settings-status')?.textContent || '').includes('Saved'),
            { message: 'settings saved confirmation' },
          );
          await page.reload();
          await page.waitFor(
            () => document.getElementById('summary-badge')?.textContent?.trim() === 'Idle',
            { message: 'Idle after reload' },
          );
          await page.click('#btn-settings');
          await page.waitForSelector('#settings-drawer', { visible: true });
          assert.equal(await page.getValue('#input-click1-timeout'), '60');
          assert.equal(await page.getValue('#input-reminder-interval'), '300');
          await page.click('#btn-settings'); // Close drawer

          // 3. AWAITING_CLICK1 (ScriptText): neutral attribution, countdown, collapse, Deny -> Audit
          const sse1 = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptText',
            callerPlugin: 'cached-ram-build',
            reason: 'Browser UI ScriptText deny test',
            script: 'Write-Output "secret-script-line"\n',
            args: ['--dry-run'],
            workDir: ctx.tempRoot,
            encoding: 'auto',
          });
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1',
            { message: 'AWAITING_CLICK1 rendered' },
          );
          await page.waitFor(
            () => !(document.getElementById('btn-deny')?.disabled),
            { message: 'Click-1 buttons enabled' },
          );
          const targetText1 = await page.getText('#active-target');
          assert.equal(targetText1, 'Unsigned script text, requested by cached-ram-build');
          assert.match(await page.getText('#active-attribution'), /cached-ram-build/);
          assert.equal(await page.isVisible('#countdown-wrap'), true);
          assert.match(await page.getText('#countdown-text'), /Auto-cancels in/);
          await page.assertNoHorizontalOverflow();

          // Script viewer collapse / expand toggle
          await page.click('#btn-toggle-script');
          assert.equal(await page.getText('#btn-toggle-script'), 'Expand');
          await page.click('#btn-toggle-script');
          assert.equal(await page.getText('#btn-toggle-script'), 'Collapse');

          // Deny transitions to Live Audit History
          await page.click('#btn-deny');
          await page.waitFor(
            () => Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 1,
            { message: 'audit count incremented after deny' },
          );
          assert.equal(await page.isVisible('#empty-state'), true);
          await sse1.textPromise;

          // 4. ScriptFile broker-verified publisher + RUNNING live output + Follow + FIFO queue + Reminder + Kill
          const scriptFilePath = path.join(ctx.tempRoot, 'trusted.ps1');
          fs.writeFileSync(scriptFilePath, 'Write-Output "running-script-file"\n', 'utf8');
          const sse2 = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptFile',
            callerPlugin: 'test-plugin',
            reason: 'CHATTY broker-verified ScriptFile test',
            script: 'Write-Output "running-script-file"\n',
            args: ['-Verbose'],
            workDir: ctx.tempRoot,
            encoding: 'auto',
            targetMeta: {
              originalPath: scriptFilePath,
              canonicalPath: scriptFilePath,
              extension: '.ps1',
              subsystem: 'PowerShell',
              publisher: 'SPOOFED BY CLIENT',
            },
          });
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1',
            { message: 'ScriptFile AWAITING_CLICK1 rendered' },
          );
          await page.waitFor(
            () => !(document.getElementById('btn-approve')?.disabled),
            { message: 'ScriptFile approve enabled' },
          );
          const sfTarget = await page.getText('#active-target');
          assert.match(sfTarget, /CN=Verified Broker Test/);
          assert.equal(sfTarget.includes('SPOOFED BY CLIENT'), false, 'Client-supplied publisher must be ignored');

          await page.click('#btn-approve');
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'RUNNING',
            { message: 'ScriptFile entered RUNNING' },
          );
          await page.waitFor(
            () => {
              const txt = document.getElementById('output-viewport')?.textContent || '';
              return txt.length > 100 && (txt.includes('err-line') || txt.includes('PPPP'));
            },
            { message: 'live output streamed into viewport' },
          );

          // Follow output toggle
          assert.equal(await page.hasClass('#btn-follow-output', 'active'), true);
          await page.click('#btn-follow-output');
          assert.equal(await page.hasClass('#btn-follow-output', 'active'), false);
          await page.click('#btn-follow-output');
          assert.equal(await page.hasClass('#btn-follow-output', 'active'), true);

          // 5. Pending FIFO queue + reminder banner dismiss
          const sse3 = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptText',
            callerPlugin: 'queue-test',
            reason: 'Queued secondary request',
            script: 'Write-Output "queued"',
            args: [],
            workDir: ctx.tempRoot,
            encoding: 'auto',
          });
          await page.waitFor(
            () => Number(document.getElementById('queue-count-badge')?.textContent || '0') === 1,
            { message: 'queued request badge updated' },
          );
          assert.equal(await page.isVisible('#queue-section'), true);
          await page.waitForSelector('#reminder-banner', { visible: true, timeoutMs: 5000 });
          await page.click('#btn-dismiss-reminder');
          await page.waitFor(
            () => document.getElementById('reminder-banner')?.classList.contains('hidden'),
            { message: 'reminder banner dismissed' },
          );

          // Cancel queued request from queue card before killing active
          await page.click('#queue-list .queue-item button');
          await page.waitFor(
            () => Number(document.getElementById('queue-count-badge')?.textContent || '0') === 0,
            { message: 'queued request cancelled' },
          );
          await sse3.textPromise;

          // Two-Click Arm Kill active RUNNING job
          await page.click('#btn-kill');
          await page.waitFor(
            () => document.getElementById('btn-kill')?.classList.contains('armed'),
            { message: 'kill button armed' },
          );
          assert.equal(await page.getText('#btn-kill-label'), 'Confirm Kill');
          await sleep(300); // pass 250ms guard
          await page.click('#btn-kill');
          await page.waitFor(
            () => document.getElementById('active-card')?.classList.contains('hidden'),
            { message: 'active job killed and cleared' },
          );
          await sse2.textPromise;

          // 6. Audit History: Two-Click Arm Archive -> Archived tab -> selector -> Open Folder spy
          await page.waitFor(
            () => Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 3,
            { message: 'audit count >= 3' },
          );
          await page.click('#btn-archive-audit');
          await page.waitFor(
            () => document.getElementById('btn-archive-audit')?.classList.contains('armed'),
            { message: 'archive button armed' },
          );
          assert.equal(await page.getText('#btn-archive-audit-label'), 'Confirm');
          await sleep(300);
          await page.click('#btn-archive-audit');
          await page.waitFor(
            () => Number(document.getElementById('archive-count-badge')?.textContent || '0') >= 1,
            { message: 'archive created' },
          );

          await page.click('#tab-audit-archived');
          await page.waitForSelector('#audit-panel-archived', { visible: true });
          await page.waitFor(
            () => !document.getElementById('archive-select')?.disabled,
            { message: 'archive selector enabled' },
          );
          await page.waitFor(
            () => document.querySelectorAll('#archive-list .audit-item').length >= 1,
            { message: 'archived audit entries rendered' },
          );

          await page.click('#btn-open-archives');
          await page.waitFor(
            () => true,
            { timeoutMs: 200 },
          );
          await sleep(80);
          assert.equal(openArchiveCalls.length, 1, 'Expected openArchiveDir spy to be invoked once');

          await page.click('#tab-audit-live');
          await page.waitForSelector('#audit-panel-live', { visible: true });
          await page.assertNoHorizontalOverflow();
          await page.assertClean();
        });
      } finally {
        if (page) await page.close();
        if (browser) await browser.close();
      }
    },
  );
  return 'EE BrowserUi workflows passed';
}, { serial: true });

await runAndFinish({ jsonReport: opts.jsonReport, concurrency: 1 });
