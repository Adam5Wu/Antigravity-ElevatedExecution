/**
 * Real Headless Chromium end-to-end UI workflow suite for Elevated Execution (`elevated-exec`).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  launchBrowser,
  resolveChromiumExecutable,
  shouldFailOnMissingBrowser,
} from '../shared/test/headlessBrowser.mjs';
import { readSidecarVersion } from '../shared/js/sidecarBootstrap.mjs';
import {
  parseSuiteArgs,
  createSuiteRunner,
  createWithBroker,
  createFakeHelperTransport,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrowserUi.mjs');
const { withBroker } = await createWithBroker(opts.repoRoot);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const SKIP_MARKER = '__TESTKIT_SKIP__:';

let sharedBrowser = null;

async function ensureBrowser() {
  const browserExe = resolveChromiumExecutable();
  if (!browserExe) {
    if (shouldFailOnMissingBrowser()) {
      assert.fail('No Chromium/Chrome/Edge executable available in CI.');
    }
    throw new Error(`${SKIP_MARKER}No local Chromium/Chrome/Edge executable available.`);
  }
  if (!sharedBrowser) {
    sharedBrowser = await launchBrowser({ executablePath: browserExe, viewport: { width: 420, height: 800 } });
  }
  return sharedBrowser;
}

async function withBrokerPage(artifactName, brokerOverrides, fn) {
  const browser = await ensureBrowser();
  const openArchiveCalls = [];
  const fakeVerifyAuth = async (targetPath) =>
    String(targetPath).includes('trusted.ps1') ? 'CN=Verified Broker Test' : 'Unsigned';

  await withBroker(
    {
      stub: {
        sendClick1Deadline: true,
        click1DelayMs: 25,
        slowStartDelayMs: 600,
        delayExitMs: 12000,
        ...(brokerOverrides?.stub || {}),
      },
      brokerOpts: {
        verifyAuthenticode: fakeVerifyAuth,
        openArchiveDir: (dir) => {
          openArchiveCalls.push(dir);
        },
        reminderIntervalMs: 80,
        ...(brokerOverrides?.brokerOpts || {}),
      },
    },
    async (ctx) => {
      const baseUrl = `http://127.0.0.1:${ctx.broker.webPort}/?token=${encodeURIComponent(ctx.uiToken)}`;
      try {
        await browser.withPage(artifactName, (page) => fn(page, ctx, baseUrl, openArchiveCalls));
      } finally {
        ctx.broker.webServer?.closeAllConnections?.();
        ctx.broker.ipcServer?.closeAllConnections?.();
      }
    },
  );
}

async function openAndDenyRequest(page, ctx, reason, callerPlugin = 'test-plugin') {
  const sse = await ctx.openSse({
    protocolVersion: 2,
    mode: 'ScriptText',
    callerPlugin,
    reason,
    script: `Write-Output "${reason}"\n`,
    args: [],
    workDir: ctx.tempRoot,
    encoding: 'auto',
  });
  await page.waitFor(
    (expectedReason) =>
      document.getElementById('active-reason')?.textContent?.trim() === expectedReason &&
      document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1' &&
      !document.getElementById('btn-deny')?.disabled,
    { args: [reason], message: `deny button enabled for ${reason}` },
  );
  await page.click('#btn-deny');
  await page.waitForHidden('#active-card');
  await sse.textPromise;
}

runCase('A5-BROWSER-01', 'Idle state, #panel-version manifest check, narrow viewport, theme & POST auth, Settings presets, reload & validation', async () => {
  const expectedVerTag = readSidecarVersion(path.join(opts.repoRoot, 'sidecars', 'broker'));
  assert.match(expectedVerTag, /^v\d+\.\d+\.\d+/);
  const pkgVer = JSON.parse(fs.readFileSync(path.join(opts.repoRoot, 'sidecars', 'broker', 'package.json'), 'utf8')).version;
  const pluginVer = JSON.parse(fs.readFileSync(path.join(opts.repoRoot, 'plugin.json'), 'utf8')).version;
  assert.match(pkgVer, /^\d+\.\d+\.\d+/);
  assert.equal(pkgVer, pluginVer);
  assert.equal(expectedVerTag, `v${pkgVer}`);

  await withBrokerPage('ee-browser-ui-idle-settings', {}, async (page, ctx, baseUrl) => {
    await page.goto(baseUrl);
    await page.waitForText('#summary-badge', 'Idle');
    assert.equal(await page.isVisible('#panel-version'), true);
    assert.equal(await page.getText('#panel-version'), expectedVerTag);
    assert.equal(await page.isVisible('#empty-state'), true);
    assert.equal(await page.isVisible('#active-card'), false);
    await page.assertNoHorizontalOverflow();

    await page.setViewport(280, 800);
    assert.equal(await page.isVisible('#panel-version'), true);
    const verRect = await page.getRect('#panel-version');
    assert.ok(verRect && verRect.width > 0 && verRect.height > 0, '#panel-version must have non-zero bounding box at 280px');
    assert.ok(verRect.left >= 0 && verRect.right <= 280, `#panel-version must fit within 280px viewport (left=${verRect.left}, right=${verRect.right})`);
    await page.assertNoHorizontalOverflow();
    await page.setViewport(420, 800);

    await page.assertThemeAndApiContract({ token: ctx.uiToken });

    await page.click('#btn-settings');
    await page.waitForSelector('#settings-drawer', { visible: true });
    await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="60"]');
    await page.click('.preset-btn[data-target="input-reminder-interval"][data-val="300"]');
    assert.equal(await page.getValue('#input-click1-timeout'), '60');
    assert.equal(await page.getValue('#input-reminder-interval'), '300');
    await page.click('#btn-save-config');
    await page.waitForText('#settings-status', /Saved/);

    await page.reload();
    await page.waitForText('#summary-badge', 'Idle');
    await page.click('#btn-settings');
    await page.waitForSelector('#settings-drawer', { visible: true });
    assert.equal(await page.getValue('#input-click1-timeout'), '60');
    assert.equal(await page.getValue('#input-reminder-interval'), '300');

    // Invalid negative timeout rejected client-side via #toast-banner
    await page.fill('#input-click1-timeout', '-5');
    await page.click('#btn-save-config');
    await page.waitForSelector('#toast-banner', { visible: true });
    assert.match(await page.getText('#toast-banner'), /whole integers between 0 and 86400/i);
    await page.assertNoHorizontalOverflow();
    await page.assertClean();
  });
  return 'Idle, theme, auth, Settings persistence & validation passed';
}, { serial: true });

runCase('A5-BROWSER-02', 'SLOW_START pre-click1Shown disabled state, 0 timeout & AWAITING_UAC uac_approved + cancel', async () => {
  let emitUacApproved = null;
  const baseTransport = createFakeHelperTransport({
    sendClick1Deadline: true,
    click1DelayMs: 25,
    slowStartDelayMs: 600,
    delayExitMs: 12000,
  });
  const wrappedTransport = {
    ...baseTransport,
    spawnHelper: (extraArgs, cbs) =>
      baseTransport.spawnHelper(extraArgs, {
        ...cbs,
        onEvent: (ev) => {
          cbs?.onEvent?.(ev);
          if (ev?.event === 'uac_started' && ev.requestId) {
            emitUacApproved = () => cbs?.onEvent?.({ event: 'uac_approved', requestId: ev.requestId });
          }
        },
      }),
  };

  await withBrokerPage('ee-browser-ui-uac', { brokerOpts: { helperTransport: wrappedTransport } }, async (page, ctx, baseUrl) => {
    await page.goto(baseUrl);
    await page.waitForText('#summary-badge', 'Idle');

    await page.click('#btn-settings');
    await page.waitForSelector('#settings-drawer', { visible: true });
    await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="0"]');
    await page.click('#btn-save-config');
    await page.waitForText('#settings-status', /Saved/);
    await page.click('#btn-settings');

    const sseSlow = await ctx.openSse({
      protocolVersion: 2,
      mode: 'ScriptText',
      callerPlugin: 'slow-start-test',
      reason: 'SLOW_START pre-click1 check',
      script: 'Write-Output "slow-start"\n',
      args: [],
      workDir: ctx.tempRoot,
      encoding: 'auto',
    });
    await page.waitForText('#active-state-badge', 'AWAITING_CLICK1');
    assert.equal(await page.isDisabled('#btn-approve'), true);
    assert.equal(await page.isDisabled('#btn-deny'), true);
    assert.match(await page.getText('#uac-hint'), /Initializing Click-1 dialog/);

    await page.waitFor(() => !document.getElementById('btn-deny')?.disabled, {
      message: 'SLOW_START Click-1 buttons enabled after dialog shown',
    });
    assert.match(await page.getText('#countdown-text'), /No timeout \(manual decision required\)/);
    await page.click('#btn-deny');
    await page.waitForText('#audit-count-badge', '1');
    await sseSlow.textPromise;

    const sseUac = await ctx.openSse({
      protocolVersion: 2,
      mode: 'ScriptText',
      callerPlugin: 'uac-cancel-test',
      reason: 'AWAIT_UAC_HANG cancel check',
      script: 'Write-Output "uac-hang"\n',
      args: [],
      workDir: ctx.tempRoot,
      encoding: 'auto',
    });
    await page.waitFor(
      () =>
        !document.getElementById('active-card')?.classList.contains('hidden') &&
        document.getElementById('active-reason')?.textContent?.trim() === 'AWAIT_UAC_HANG cancel check' &&
        document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1' &&
        !document.getElementById('btn-approve')?.disabled,
      { message: 'AWAIT_UAC_HANG approve enabled' },
    );
    await page.click('#btn-approve');
    await page.waitForText('#active-state-badge', 'AWAITING_UAC');
    assert.match(await page.getText('#uac-hint'), /Waiting for Windows UAC prompt/);
    assert.equal(await page.isVisible('#btn-approve'), false);
    assert.equal(await page.isVisible('#btn-deny'), false);
    assert.equal(await page.isVisible('#btn-cancel'), true);
    assert.ok(emitUacApproved, 'expected uac_started hook for uac_approved check');
    emitUacApproved();
    await page.waitForText('#uac-hint', 'UAC approved — starting elevated runner…');
    assert.equal(await page.getText('#active-state-badge'), 'AWAITING_UAC');
    assert.equal(await page.isVisible('#btn-cancel'), true);
    assert.equal(await page.isDisabled('#btn-cancel'), false);
    await page.assertNoHorizontalOverflow();
    await page.click('#btn-cancel');
    await page.waitForHidden('#active-card');
    await sseUac.textPromise;

    await page.assertClean();
  });
  return 'SLOW_START, 0-timeout & AWAITING_UAC uac_approved + cancel passed';
}, { serial: true });

runCase('A5-BROWSER-03', 'Click-1 Deny, verified ScriptFile RUNNING, queue, reminder & Kill arm', async () => {
  await withBrokerPage('ee-browser-ui-running-kill', {}, async (page, ctx, baseUrl) => {
    await page.goto(baseUrl);
    await page.waitForText('#summary-badge', 'Idle');

    // Configure 60s timeout for countdown check
    await page.click('#btn-settings');
    await page.waitForSelector('#settings-drawer', { visible: true });
    await page.click('.preset-btn[data-target="input-click1-timeout"][data-val="60"]');
    await page.click('#btn-save-config');
    await page.waitForText('#settings-status', /Saved/);
    await page.click('#btn-settings');

    // ScriptText AWAITING_CLICK1: attribution, countdown, script collapse, Deny -> Audit
    const sse1 = await ctx.openSse({
      protocolVersion: 2,
      mode: 'ScriptText',
      callerPlugin: 'cached-ram-build',
      reason: 'Browser UI ScriptText deny test',
      script: 'Write-Output "secret-script-line"\n',
      args: ['--dry-run'],
      workDir: ctx.tempRoot,
      encoding: 'auto',
    });
    await page.waitForText('#active-state-badge', 'AWAITING_CLICK1');
    await page.waitFor(() => !document.getElementById('btn-deny')?.disabled, { message: 'Click-1 buttons enabled' });
    assert.equal(await page.getText('#active-target'), 'Unsigned script text, requested by cached-ram-build');
    assert.match(await page.getText('#active-attribution'), /cached-ram-build/);
    assert.equal(await page.isVisible('#countdown-wrap'), true);
    assert.match(await page.getText('#countdown-text'), /Auto-cancels in/);
    await page.assertNoHorizontalOverflow();

    await page.click('#btn-toggle-script');
    assert.equal(await page.getText('#btn-toggle-script'), 'Expand');
    await page.click('#btn-toggle-script');
    assert.equal(await page.getText('#btn-toggle-script'), 'Collapse');

    await page.click('#btn-deny');
    await page.waitFor(() => Number(document.getElementById('audit-count-badge')?.textContent || '0') === 1 && document.getElementById('active-card')?.classList.contains('hidden'), {
      message: 'audit count incremented after deny and active card cleared',
    });
    assert.equal(await page.isVisible('#empty-state'), true);
    await sse1.textPromise;

    // ScriptFile broker-verified publisher + RUNNING live output + Follow + Queue + Reminder + Kill
    const scriptFilePath = path.join(ctx.tempRoot, 'trusted.ps1');
    fs.writeFileSync(scriptFilePath, 'Write-Output "running-script-file"\n', 'utf8');
    const sse2 = await ctx.openSse({
      protocolVersion: 2,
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
      () =>
        !document.getElementById('active-card')?.classList.contains('hidden') &&
        document.getElementById('active-reason')?.textContent?.trim() === 'CHATTY broker-verified ScriptFile test' &&
        document.getElementById('active-state-badge')?.textContent?.trim() === 'AWAITING_CLICK1' &&
        !document.getElementById('btn-approve')?.disabled,
      { message: 'ScriptFile approve enabled' },
    );
    const sfTarget = await page.getText('#active-target');
    assert.match(sfTarget, /CN=Verified Broker Test/);
    assert.equal(sfTarget.includes('SPOOFED BY CLIENT'), false, 'Client-supplied publisher must be ignored');

    await page.click('#btn-approve');
    await page.waitForText('#active-state-badge', 'RUNNING');
    await page.waitFor(() => {
      const txt = document.getElementById('output-viewport')?.textContent || '';
      return txt.length > 100 && (txt.includes('err-line') || txt.includes('PPPP'));
    }, { message: 'live output streamed into viewport' });

    assert.equal(await page.hasClass('#btn-follow-output', 'active'), true);
    await page.click('#btn-follow-output');
    assert.equal(await page.hasClass('#btn-follow-output', 'active'), false);
    await page.click('#btn-follow-output');
    assert.equal(await page.hasClass('#btn-follow-output', 'active'), true);

    const sse3 = await ctx.openSse({
      protocolVersion: 2,
      mode: 'ScriptText',
      callerPlugin: 'queue-test',
      reason: 'Queued secondary request',
      script: 'Write-Output "queued"',
      args: [],
      workDir: ctx.tempRoot,
      encoding: 'auto',
    });
    await page.waitForText('#queue-count-badge', '1');
    assert.equal(await page.isVisible('#queue-section'), true);
    await page.waitForSelector('#reminder-banner', { visible: true, timeoutMs: 5000 });
    await page.click('#btn-dismiss-reminder');
    await page.waitForHidden('#reminder-banner');

    await page.click('#queue-list .queue-item button');
    await page.waitForText('#queue-count-badge', '0');
    await sse3.textPromise;

    await page.click('#btn-kill');
    await page.waitFor(() => document.getElementById('btn-kill')?.classList.contains('armed'), {
      message: 'kill button armed (pre-Escape)',
    });
    await page.press('Escape');
    await page.waitFor(() => !document.getElementById('btn-kill')?.classList.contains('armed'), {
      message: 'kill button disarmed on Escape',
    });

    await page.click('#btn-kill');
    await page.waitFor(() => document.getElementById('btn-kill')?.classList.contains('armed'), {
      message: 'kill button armed',
    });
    assert.equal(await page.getText('#btn-kill-label'), 'Confirm Kill');
    await sleep(300);
    await page.click('#btn-kill');
    await page.waitForHidden('#active-card');
    await sse2.textPromise;

    await page.assertClean();
  });
  return 'Deny, verified ScriptFile RUNNING, queue, reminder & Kill passed';
}, { serial: true });

runCase('A5-BROWSER-04', 'Live audit expand/collapse, Archive Escape/confirm, multi-archive & corrupt gzip', async () => {
  await withBrokerPage(
    'ee-browser-ui-archives',
    {},
    async (page, ctx, baseUrl, openArchiveCalls) => {
      await page.goto(baseUrl);
      await page.waitForText('#summary-badge', 'Idle');

      await openAndDenyRequest(page, ctx, 'First archive entry', 'archive-1-test');
      await page.waitForText('#audit-count-badge', '1');

      await page.click('#audit-list .audit-item:first-child summary');
      await page.waitFor(() => Boolean(document.querySelector('#audit-list .audit-item:first-child')?.open), {
        message: 'live audit details expanded',
      });
      assert.equal(await page.isVisible('#audit-list .audit-item:first-child .audit-detail'), true);
      await page.assertNoHorizontalOverflow();
      await page.click('#audit-list .audit-item:first-child summary');
      await page.waitFor(() => !document.querySelector('#audit-list .audit-item:first-child')?.open, {
        message: 'live audit details collapsed',
      });

      await page.click('#btn-archive-audit');
      await page.waitFor(() => document.getElementById('btn-archive-audit')?.classList.contains('armed'), {
        message: 'archive button armed (pre-Escape)',
      });
      await page.press('Escape');
      await page.waitFor(() => !document.getElementById('btn-archive-audit')?.classList.contains('armed'), {
        message: 'archive button disarmed on Escape',
      });

      await page.click('#btn-archive-audit');
      await page.waitFor(() => document.getElementById('btn-archive-audit')?.classList.contains('armed'), {
        message: 'archive button armed',
      });
      assert.equal(await page.getText('#btn-archive-audit-label'), 'Confirm');
      await sleep(300);
      await page.click('#btn-archive-audit');
      await page.waitForText('#archive-count-badge', '1');

      await openAndDenyRequest(page, ctx, 'Second archive entry', 'archive-2-test');
      await page.waitForText('#audit-count-badge', '1');
      await page.clickTwoClickArm('#btn-archive-audit');
      await page.waitForText('#archive-count-badge', '2');

      await page.click('#tab-audit-archived');
      await page.waitForSelector('#audit-panel-archived', { visible: true });
      await page.waitFor(() => !document.getElementById('archive-select')?.disabled, {
        message: 'archive selector enabled',
      });
      const archValues = await page.evaluate(() => Array.from(document.getElementById('archive-select')?.options || []).map((o) => o.value));
      assert.ok(archValues.length >= 2, `Expected >= 2 archives, got ${archValues.length}`);
      await page.selectOption('#archive-select', archValues[1]);
      await page.waitFor(() => document.querySelectorAll('#archive-list .audit-item').length >= 1, {
        message: 'archive #1 entries rendered after switching selector',
      });
      await page.selectOption('#archive-select', archValues[0]);
      await page.waitFor(() => document.querySelectorAll('#archive-list .audit-item').length >= 1, {
        message: 'archive #2 entries rendered after switching back',
      });

      await page.click('#btn-open-archives');
      await sleep(80);
      assert.equal(openArchiveCalls.length, 1, 'Expected openArchiveDir spy to be invoked once');
      await page.assertClean();

      // Corrupt archive error banner
      page.allowHttpStatus('/api/action', 422);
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
      await page.assertNoHorizontalOverflow();
      await page.assertClean();
    },
  );
  return 'Live audit, Archive Escape/confirm, multi-archive & corrupt gzip passed';
}, { serial: true });

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 1,
  onFinally: async () => {
    if (sharedBrowser) {
      const browser = sharedBrowser;
      sharedBrowser = null;
      await browser.close();
    }
  },
});
