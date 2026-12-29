//#region Errors
window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  if (typeof logger !== 'undefined' && logger && typeof logger.error === 'function') {
    logger.error(msg);
  }
  rs_report_uncaught(error, msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  if (typeof logger !== 'undefined' && logger && typeof logger.error === 'function') {
    logger.error(msg);
  }
  rs_report_uncaught(err, msg);
};

// Render a structured failure row for an uncaught error only when no result
// row is shown yet. The helper lives here so the error handlers stay small.
function rs_report_uncaught(error, message) {
  try {
    if (typeof RSHandoff === 'undefined' || !RSHandoff || typeof RSHandoff.renderUncaught !== 'function') return;
    const row = typeof document !== 'undefined' ? document.getElementById('rs-result') : null;
    if (row && row.hidden === false) return;
    const stage = RS_STAGE === 'chain' || RS_STAGE === 'handoff' ? RS_STAGE : 'gate';
    const nowMs = RSHandoff.now();
    const totalMs = Math.max(0, Math.round(nowMs - RS_START_MS));
    const entryMs = RS_ENTRY_MS || (stage === 'handoff' ? 0 : totalMs);
    const handoffMs = stage === 'handoff' ? Math.max(0, totalMs - entryMs) : 0;
    const detail = message || (error && error.message ? error.message : String(error || 'runtime_error'));
    RSHandoff.renderUncaught(detail, { stage: stage, entryMs: entryMs, handoffMs: handoffMs });
    if (typeof hide_success === 'function') hide_success();
    if (typeof set_status === 'function') set_status('Failed');
  } catch (ignore) {}
}
//#endregion

//#region Loader
const LOAD_TIMEOUT_MS = 15000;

// Base URL for the rest of the src/ chain. Derived from where main.js itself
// was loaded from, so dependencies use the same local page origin.
const CHAIN_BASE = (function () {
  const self = document.currentScript && document.currentScript.src;
  // Strip the trailing "src/main.js" (and any query string) to get the root
  // that contains the src/ directory.
  const m = self && self.match(/^(.*\/)src\/main\.js(?:\?.*)?$/);
  return m ? m[1] : '';
})();

function rs_debugNativePathRequested(search) {
  return /(?:\?|&)(?:full|debug|slow)=1(?:&|$)/.test(String(search || ''));
}

function load_script(src) {
  if (CHAIN_BASE && src.indexOf('://') === -1) {
    src = CHAIN_BASE + src;
  }
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timeout loading script: ${src}`));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timer);
      script.onload = null;
      script.onerror = null;
      script.remove();
    }

    // Exact local URL: AppCache keys include query strings. No cache-busting suffix.
    script.src = src;
    script.onload = () => {
      cleanup();
      resolve();
    };
    script.onerror = () => {
      cleanup();
      reject(new Error(`Failed to load script: ${src}`));
    };

    document.head.appendChild(script);
  });
}
//#endregion

//#region Wrapper state
let RS_START_MS = RSHandoff.now();
let RS_STAGE = 'gate';
let RS_ENTRY_MS = 0;
//#endregion

//#region Bootstrap
async function main() {
  RS_START_MS = RSHandoff.now();
  RS_STAGE = 'gate';
  RS_ENTRY_MS = 0;

  await load_script('src/core.js');
  logger.init();

  version.init();

  await load_script('src/firmware/supported.js');

  const gate = RSHandoff.checkFirmwareGate({
    userAgent: navigator.userAgent,
    console: version.console,
    fwVersion: FW_VERSION,
    supportedFirmwares: typeof SUPPORTED_FIRMWARES !== 'undefined' ? SUPPORTED_FIRMWARES : null,
  });

  if (!gate.ok) {
    const error = 'fw_gate:' + gate.reason;
    show_firmware(FW_VERSION || 'unknown', false);
    logger.info(`Firmware ${FW_VERSION || 'unknown'} is not supported by this build.`);
    logger.info(`Target firmware gate failed: ${error}. Only PS5 14.42 is supported.`);
    set_status('Unsupported firmware');
    RSHandoff.renderResult({
      stage: 'gate',
      ok: false,
      entry_ms: 0,
      handoff_ms: 0,
      uri: null,
      probe_attempts: 0,
      probe_ok: null,
      error,
    });
    return;
  }

  show_firmware(FW_VERSION, true);
  logger.info(`Detected PS5 firmware ${FW_VERSION} — supported.`);

  // Validate ?pmurl= before the heap/chain work starts.
  const payload = RSHandoff.choosePayloadUri(window.location.search);
  if (!payload.ok) {
    const error = payload.error || 'bad_pmurl';
    logger.info(`Invalid payload URL: ${error}`);
    set_status('Invalid payload URL');
    RSHandoff.renderResult({
      stage: 'gate',
      ok: false,
      entry_ms: Math.max(0, Math.round(RSHandoff.now() - RS_START_MS)),
      handoff_ms: 0,
      uri: null,
      probe_attempts: 0,
      probe_ok: null,
      error,
    });
    return;
  }

  // Reject debug/full native paths before chain work. The 14.42 offset table
  // still has placeholder gadgets, and the original boot path is not
  // calibrated for 14.42.
  if (rs_debugNativePathRequested(window.location.search)) {
    const error = 'debug_path_unsupported';
    logger.info('Debug/full native paths are disabled on 14.42.');
    set_status('Unsupported debug path');
    RSHandoff.renderResult({
      stage: 'gate',
      ok: false,
      entry_ms: Math.max(0, Math.round(RSHandoff.now() - RS_START_MS)),
      handoff_ms: 0,
      uri: null,
      probe_attempts: 0,
      probe_ok: null,
      error,
    });
    return;
  }

  RS_STAGE = 'chain';

  await load_script(`src/firmware/offsets/${FW_VERSION}.js`);
  if (typeof OFFSETS === 'undefined' || OFFSETS.firmware !== FW_VERSION) {
    throw new Error(`Offsets do not match firmware ${FW_VERSION}`);
  }
  if (OFFSETS.calibrated === false) {
    logger.debug(`offsets: placeholder values for ${FW_VERSION}`);
  }
  await load_script(`src/firmware/calibration/${FW_VERSION}.js`);
  if (typeof GEOMETRY === 'undefined' || GEOMETRY.firmware !== FW_VERSION) {
    throw new Error(`Calibration does not match firmware ${FW_VERSION}`);
  }
  if (!GEOMETRY.calibrated) {
    logger.debug(`geometry: placeholder values for ${FW_VERSION}`);
  }
  await load_script('src/firmware/impl.js');
  await load_script('src/webkit/arw.js');
  await load_script('src/native/boot.fast.js');
  await load_script('src/native/rop.js');
  await load_script('src/native/call.js');
  await load_script('src/native/arena.js');
  await load_script('src/userland.js');
  await load_script('src/webkit/fontranges-entry.js');

  const result = await fontranges_main();
  const chainDoneMs = RSHandoff.now();
  const entryMs = Math.max(0, Math.round(chainDoneMs - RS_START_MS));
  RS_ENTRY_MS = entryMs;

  if (!result.ok) {
    const verdict = String(result.verdict || 'chain_failed');
    logger.error(`verdict: ${verdict}`);
    set_status('Failed');
    RSHandoff.renderResult({
      stage: 'chain',
      ok: false,
      entry_ms: entryMs,
      handoff_ms: 0,
      uri: null,
      probe_attempts: 0,
      probe_ok: null,
      error: verdict,
    });
    return;
  }

  show_success();
  logger.debug(`pid = ${result.verdict}`);

  RS_STAGE = 'handoff';
  logger.info('');
  logger.ok('=== Jailbreak complete — opening Payload Manager (autoload.elf) ===');
  logger.info('Next restart: tap the ELNA00001 offline cold-boot tile to run the El Nino baseline again.');

  const outcome = await RSHandoff.completeHandoff({
    search: window.location.search,
    protocol: window.location.protocol,
    window: window,
    startMs: RS_START_MS,
    chainDoneMs: chainDoneMs,
    entryMs: entryMs,
  });

  if (!outcome.ok) {
    hide_success();
    set_status('Failed');
    logger.error(`elfldr handoff failed: ${outcome.error}`);
    return;
  }
  logger.info(`via elfldr: ${outcome.url}`);
}
//#endregion

function hide_success() {
  try {
    const el = document.getElementById('success-banner');
    if (el) {
      el.hidden = true;
      el.textContent = '';
    }
  } catch (ignore) {}
}

//#region Firmware UI
// Shows the autodetected firmware under the brand line and colours it by support.
function show_firmware(fw, supported) {
  try {
    const el = document.getElementById('fw-detect');
    if (!el) return;
    el.textContent = `PS5 firmware ${fw} — ${supported ? 'supported' : 'not supported'}`;
    el.classList.remove('fw-ok', 'fw-bad');
    el.classList.add(supported ? 'fw-ok' : 'fw-bad');
    el.hidden = false;
  } catch (ignore) {}
}

// Updates the console status pill (e.g. "Ready" -> "Unsupported firmware").
function set_status(text) {
  try {
    const t = document.getElementById('status-text');
    if (t) t.textContent = text;
  } catch (ignore) {}
}

// Shown once when the chain succeeds: a green banner telling the user the El Nino
// interim baseline is opening Payload Manager and how the offline tile works.
function show_success() {
  try {
    const el = document.getElementById('success-banner');
    if (el) {
      el.innerHTML =
        '<strong>Jailbreak complete — opening Payload Manager.</strong> ' +
        'The El Nino 14.42 interim baseline is handing off to the local autoloader (autoload.elf). ' +
        'After a restart, tap the ELNA00001 offline cold-boot tile to run this baseline again.';
      el.hidden = false;
    }
    set_status('Jailbroken');
  } catch (ignore) {}
}
//#endregion

main().catch((error) => {
  const message = error && error.message ? error.message : String(error);
  try {
    if (typeof logger !== 'undefined' && logger && typeof logger.error === 'function') {
      logger.error((error && error.stack) || message);
    }
  } catch (ignore) {}
  try {
    const nowMs = RSHandoff.now();
    const stage = RS_STAGE === 'chain' || RS_STAGE === 'handoff' ? RS_STAGE : 'gate';
    const totalMs = Math.max(0, Math.round(nowMs - RS_START_MS));
    const entryMs = RS_ENTRY_MS || (stage === 'handoff' ? 0 : totalMs);
    const handoffMs = stage === 'handoff' ? Math.max(0, totalMs - entryMs) : 0;
    RSHandoff.renderResult({
      stage,
      ok: false,
      entry_ms: entryMs,
      handoff_ms: handoffMs,
      total_ms: totalMs,
      uri: null,
      probe_attempts: 0,
      probe_ok: null,
      error: message,
    });
    if (typeof hide_success === 'function') hide_success();
    if (typeof set_status === 'function') set_status('Failed');
  } catch (ignore) {}
});
