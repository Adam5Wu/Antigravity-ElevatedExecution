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
        slowStartDelayMs: 600,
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

          // High 1: Pre-click1Shown disabled state + 0 (No timeout) countdown mode
          await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="0"]');
          await page.click('#btn-save-config');
          await page.waitFor(
            () => (document.getElementById('settings-status')?.textContent || '').includes('Saved'),
            { message: 'zero timeout saved' },
          );
          await page.click('#btn-settings');

          const sseSlow = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptText',
            callerPlugin: 'slow-start-test',
            reason: 'SLOW_START pre-click1 check',
            script: 'Write-Output "slow-start"\n',
            args: [],
            workDir: ctx.tempRoot,
            encoding: 'auto',
          });
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1',
            { message: 'SLOW_START AWAITING_CLICK1 rendered' },
          );
          assert.equal(await page.evaluate(() => document.getElementById('btn-approve')?.disabled), true);
          assert.equal(await page.evaluate(() => document.getElementById('btn-deny')?.disabled), true);
          assert.match(await page.getText('#uac-hint'), /Initializing Click-1 dialog/);

          await page.waitFor(
            () => !(document.getElementById('btn-deny')?.disabled),
            { message: 'SLOW_START Click-1 buttons enabled after dialog shown' },
          );
          assert.match(await page.getText('#countdown-text'), /No timeout \(manual decision required\)/);
          await page.click('#btn-deny');
          await page.waitFor(
            () => Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 1,
            { message: 'SLOW_START denied into audit' },
          );
          await sseSlow.textPromise;

          // High 2: AWAITING_UAC state & Cancel flow
          const sseUac = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptText',
            callerPlugin: 'uac-cancel-test',
            reason: 'AWAIT_UAC_HANG cancel check',
            script: 'Write-Output "uac-hang"\n',
            args: [],
            workDir: ctx.tempRoot,
            encoding: 'auto',
          });
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1',
            { message: 'AWAIT_UAC_HANG AWAITING_CLICK1' },
          );
          await page.waitFor(
            () => !(document.getElementById('btn-approve')?.disabled),
            { message: 'AWAIT_UAC_HANG approve enabled' },
          );
          await page.click('#btn-approve');
          await page.waitFor(
            () => document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_UAC',
            { message: 'entered AWAITING_UAC state' },
          );
          assert.match(await page.getText('#uac-hint'), /Waiting for Windows UAC prompt/);
          assert.equal(await page.isVisible('#btn-approve'), false);
          assert.equal(await page.isVisible('#btn-deny'), false);
          assert.equal(await page.isVisible('#btn-cancel'), true);
          await page.click('#btn-cancel');
          await page.waitFor(
            () => document.getElementById('active-card')?.classList.contains('hidden'),
            { message: 'AWAITING_UAC cancelled cleanly' },
          );
          await sseUac.textPromise;

          // Restore click1TimeoutSeconds = 60
          await page.click('#btn-settings');
          await page.waitForSelector('#settings-drawer', { visible: true });
          await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="60"]');
          await page.click('#btn-save-config');
          await page.waitFor(
            () => (document.getElementById('settings-status')?.textContent || '').includes('Saved'),
            { message: '60s timeout restored' },
          );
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
            () =>
              Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 3 &&
              document.getElementById('active-card')?.classList.contains('hidden'),
            { message: 'audit count incremented after deny and active card cleared' },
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

          // Two-Click Arm Kill: Escape disarms first, then arm + confirm kills active RUNNING job
          await page.click('#btn-kill');
          await page.waitFor(
            () => document.getElementById('btn-kill')?.classList.contains('armed'),
            { message: 'kill button armed (pre-Escape)' },
          );
          await page.press('Escape');
          await page.waitFor(
            () => !document.getElementById('btn-kill')?.classList.contains('armed'),
            { message: 'kill button disarmed on Escape' },
          );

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

          // 6. Live audit <details> expand/collapse + overflow check
          await page.waitFor(
            () => Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 5,
            { message: 'audit count >= 5' },
          );
          await page.click('#audit-list .audit-item:first-child summary');
          await page.waitFor(
            () => Boolean(document.querySelector('#audit-list .audit-item:first-child')?.open),
            { message: 'live audit details expanded' },
          );
          assert.equal(await page.isVisible('#audit-list .audit-item:first-child .audit-detail'), true);
          await page.assertNoHorizontalOverflow();
          await page.click('#audit-list .audit-item:first-child summary');
          await page.waitFor(
            () => !document.querySelector('#audit-list .audit-item:first-child')?.open,
            { message: 'live audit details collapsed' },
          );

          // Two-Click Arm Archive: Escape disarms first, then create Archive #1
          await page.click('#btn-archive-audit');
          await page.waitFor(
            () => document.getElementById('btn-archive-audit')?.classList.contains('armed'),
            { message: 'archive button armed (pre-Escape)' },
          );
          await page.press('Escape');
          await page.waitFor(
            () => !document.getElementById('btn-archive-audit')?.classList.contains('armed'),
            { message: 'archive button disarmed on Escape' },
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
            { message: 'archive #1 created' },
          );

          // Create one more request & Archive #2 so #archive-select has >= 2 valid archives
          const sseExtra = await ctx.openSse({
            protocolVersion: 1,
            mode: 'ScriptText',
            callerPlugin: 'archive-2-test',
            reason: 'Second archive entry',
            script: 'Write-Output "arch-2"\n',
            args: [],
            workDir: ctx.tempRoot,
            encoding: 'auto',
          });
          await page.waitFor(
            () =>
              document.getElementById('active-reason')?.textContent?.trim() === 'Second archive entry' &&
              document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1' &&
              !document.getElementById('btn-deny')?.disabled,
            { message: 'extra deny button enabled for Second archive entry' },
          );
          await page.click('#btn-deny');
          await page.waitFor(
            () => Number(document.getElementById('audit-count-badge')?.textContent || '0') >= 1,
            { message: 'extra audit entry added' },
          );
          await sseExtra.textPromise;
          await page.click('#btn-archive-audit');
          await page.waitFor(
            () => document.getElementById('btn-archive-audit')?.classList.contains('armed'),
            { message: 'archive #2 armed' },
          );
          await sleep(300);
          await page.click('#btn-archive-audit');
          await page.waitFor(
            () => Number(document.getElementById('archive-count-badge')?.textContent || '0') >= 2,
            { message: 'archive #2 created' },
          );

          await page.click('#tab-audit-archived');
          await page.waitForSelector('#audit-panel-archived', { visible: true });
          await page.waitFor(
            () => !document.getElementById('archive-select')?.disabled,
            { message: 'archive selector enabled' },
          );
          const archValues = await page.evaluate(() =>
            Array.from(document.getElementById('archive-select')?.options || []).map((o) => o.value),
          );
          assert.ok(archValues.length >= 2, `Expected >= 2 archives, got ${archValues.length}`);
          await page.selectOption('#archive-select', archValues[1]);
          await page.waitFor(
            () => document.querySelectorAll('#archive-list .audit-item').length >= 1,
            { message: 'archive #1 entries rendered after switching selector' },
          );
          await page.selectOption('#archive-select', archValues[0]);
          await page.waitFor(
            () => document.querySelectorAll('#archive-list .audit-item').length >= 1,
            { message: 'archive #2 entries rendered after switching back' },
          );

          await page.click('#btn-open-archives');
          await sleep(80);
          assert.equal(openArchiveCalls.length, 1, 'Expected openArchiveDir spy to be invoked once');

          // Corrupt archive error banner
          await page.assertClean();
          const corruptName = 'audit-corrupt-test.jsonl.gz';
          const archiveDir = path.join(ctx.dataDir, 'archives');
          fs.mkdirSync(archiveDir, { recursive: true });
          fs.writeFileSync(path.join(archiveDir, corruptName), Buffer.from('NOT-VALID-GZIP'));
          await page.click('#btn-refresh');
          await page.waitFor(
            () => Array.from(document.getElementById('archive-select')?.options || []).some((o) => o.value === 'audit-corrupt-test.jsonl.gz'),
            { message: 'corrupt archive listed in selector' },
          );
          await page.selectOption('#archive-select', corruptName);
          await page.waitForSelector('#archive-status.error', { visible: true });
          assert.match(await page.getText('#archive-status'), /Failed to load archive/i);
          page.resetDiagnostics();

          await page.click('#tab-audit-live');
          await page.waitForSelector('#audit-panel-live', { visible: true });

          // Invalid settings validation feedback (-5 rejected client-side via toast banner).
          // Run last so the 3.5s auto-hiding #toast-banner cannot shift .main-scroll mid-click on buttons below it.
          await page.click('#btn-settings');
          await page.waitForSelector('#settings-drawer', { visible: true });
          await page.fill('#input-click1-timeout', '-5');
          await page.click('#btn-save-config');
          await page.waitForSelector('#toast-banner', { visible: true });
          assert.match(await page.getText('#toast-banner'), /whole integers between 0 and 86400/i);
          await page.fill('#input-click1-timeout', '60');
          await page.click('#btn-settings');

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
