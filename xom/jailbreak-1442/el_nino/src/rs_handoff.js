/*
 * PS5 14.42 wrapper handoff helpers (GPL-3.0; part of the vendored El Nino page).
 *
 * Default payload is the locally staged file:/data/rs/payloads/autoload.elf.
 * ?pmurl= may override it with an absolute http(s):// or file: URI. An HTTP
 * host must serve the ELF uncompressed with a real Content-Length so elfldr
 * can fetch it.
 */
(function (root) {
  'use strict';

  var DEFAULT_PM_URI = 'file:/data/rs/payloads/autoload.elf';
  var UA_EXACT = 'PlayStation 5/14.42';
  var UA_TOKEN_RE = /(?:^|[^0-9A-Za-z_])PlayStation 5\/14\.42(?![0-9A-Za-z_]|\.\d)/;
  var DEFAULT_HTTPS_DELAY_MS = 1000;
  var DEFAULT_PROBE_FALLBACK_MS = 500;
  var DEFAULT_OTHER_DELAY_MS = 1000;
  var MAX_PLD_DELAY_MS = 10000;
  var PROBE_TOTAL_MS = 5000;
  var PROBE_INTERVAL_MS = 50;
  var PROBE_TIMEOUT_MS = 400;
  var ELFLDR_BASE = 'http://127.0.0.1:9021/';

  function safeDecode(text, plusAsSpace) {
    try {
      var value = String(text);
      if (plusAsSpace !== false) value = value.replace(/\+/g, ' ');
      return decodeURIComponent(value);
    } catch (error) {
      return null;
    }
  }

  function parseQuery(search) {
    var out = {};
    var text = String(search == null ? '' : search);
    var q = text.indexOf('?');
    if (q !== -1) text = text.slice(q + 1);
    var hash = text.indexOf('#');
    if (hash !== -1) text = text.slice(0, hash);
    if (!text) return out;
    var parts = text.split('&');
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      if (!part) continue;
      var eq = part.indexOf('=');
      var key = safeDecode(eq === -1 ? part : part.slice(0, eq), true);
      // Keep a literal '+' in pmurl; URL paths may contain it.
      var value = safeDecode(eq === -1 ? '' : part.slice(eq + 1), key !== 'pmurl');
      if (key === null || value === null) continue;
      if (!Object.prototype.hasOwnProperty.call(out, key)) out[key] = value;
    }
    return out;
  }

  function hasPldDelay(search) {
    var params = parseQuery(search);
    if (!Object.prototype.hasOwnProperty.call(params, 'plddelay')) return false;
    var raw = params.plddelay;
    if (raw === '') return false;
    return isFinite(Number(raw));
  }

  function parsePldDelay(search) {
    var params = parseQuery(search);
    if (!Object.prototype.hasOwnProperty.call(params, 'plddelay')) return DEFAULT_HTTPS_DELAY_MS;
    var raw = params.plddelay;
    if (raw === '') return DEFAULT_HTTPS_DELAY_MS;
    var value = Number(raw);
    if (!isFinite(value)) return DEFAULT_HTTPS_DELAY_MS;
    if (value < 0) return 0;
    if (value > MAX_PLD_DELAY_MS) return MAX_PLD_DELAY_MS;
    return Math.floor(value);
  }

  function isAllowedPmUri(uri) {
    if (typeof uri !== 'string' || !uri) return false;
    if (/[\u0000-\u0020\u007f]/.test(uri)) return false;
    if (/^file:/i.test(uri)) {
      var fileMatch = /^file:(\/{1,3})([\s\S]+)$/i.exec(uri);
      if (!fileMatch) return false;
      if (fileMatch[1].length === 2) return false;
      var path = fileMatch[2];
      if (path.charAt(0) === '/' || path.charAt(0) === '\\') return false;
      return true;
    }
    if (/^https?:\/\//i.test(uri)) {
      if (typeof URL === 'function') {
        try {
          var parsed = new URL(uri);
          return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && !!parsed.hostname;
        } catch (error) {
          return false;
        }
      }
      return /^https?:\/\/[^\/\s?#]+/i.test(uri);
    }
    return false;
  }

  function choosePayloadUri(search) {
    var params = parseQuery(search);
    if (Object.prototype.hasOwnProperty.call(params, 'pmurl')) {
      var override = params.pmurl;
      if (!override || !isAllowedPmUri(override)) {
        return { ok: false, uri: null, source: 'pmurl', error: 'bad_pmurl' };
      }
      return { ok: true, uri: override, source: 'pmurl', error: null };
    }
    return { ok: true, uri: DEFAULT_PM_URI, source: 'default', error: null };
  }

  function uaTokenMatches(userAgent) {
    return typeof userAgent === 'string' && UA_TOKEN_RE.test(userAgent);
  }

  function checkFirmwareGate(input) {
    var data = input || {};
    if (!uaTokenMatches(data.userAgent)) return { ok: false, reason: 'ua_token' };
    if (data.console !== 5) return { ok: false, reason: 'console' };
    if (data.fwVersion !== '14.42') return { ok: false, reason: 'firmware' };
    if (!Array.isArray(data.supportedFirmwares) || data.supportedFirmwares.indexOf('14.42') === -1) {
      return { ok: false, reason: 'supported' };
    }
    return { ok: true, reason: null };
  }

  function buildHandoffUrl(payloadUri) {
    if (!isAllowedPmUri(payloadUri)) return null;
    return ELFLDR_BASE + '?uri=' + encodeURIComponent(payloadUri);
  }

  function getLocation(options) {
    if (options && options.location) return options.location;
    if (options && options.window && options.window.location) return options.window.location;
    if (typeof window !== 'undefined' && window && window.location) return window.location;
    if (typeof location !== 'undefined') return location;
    return null;
  }

  function getSearch(options) {
    if (options && options.search !== undefined) return options.search;
    var loc = getLocation(options);
    return loc && loc.search ? loc.search : '';
  }

  function getProtocol(options) {
    if (options && options.protocol !== undefined) return options.protocol;
    var loc = getLocation(options);
    return loc && loc.protocol ? loc.protocol : '';
  }

  function now(options) {
    if (options && typeof options.now === 'function') return options.now();
    if (typeof performance !== 'undefined' && performance && typeof performance.now === 'function') {
      return performance.now();
    }
    if (
      typeof window !== 'undefined' &&
      window &&
      window.performance &&
      typeof window.performance.now === 'function'
    ) {
      return window.performance.now();
    }
    return Date.now();
  }

  function sleepMs(ms, options) {
    if (options && typeof options.sleep === 'function') return Promise.resolve(options.sleep(ms));
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function probeOnce(fetchImpl, url, options) {
    var timeoutMs =
      options && options.probeTimeoutMs != null ? options.probeTimeoutMs : PROBE_TIMEOUT_MS;
    var setT = (options && options.setTimeoutImpl) || setTimeout;
    var clearT = (options && options.clearTimeoutImpl) || clearTimeout;
    var AbortCtor =
      (options && options.abortCtor) ||
      (typeof AbortController === 'function' ? AbortController : null);

    return new Promise(function (resolve) {
      var settled = false;
      var controller = null;
      var timer = null;

      function finish(ok) {
        if (settled) return;
        settled = true;
        if (timer !== null && timer !== undefined) {
          try {
            clearT(timer);
          } catch (error) {}
        }
        resolve(ok);
      }

      if (!fetchImpl) {
        finish(false);
        return;
      }

      try {
        if (AbortCtor) controller = new AbortCtor();
      } catch (error) {
        controller = null;
      }

      timer = setT(function () {
        try {
          if (controller && typeof controller.abort === 'function') controller.abort();
        } catch (error) {}
        finish(false);
      }, timeoutMs);

      try {
        var init = { mode: 'no-cors', cache: 'no-store' };
        if (controller) init.signal = controller.signal;
        Promise.resolve(fetchImpl(url, init)).then(
          function () {
            finish(true);
          },
          function () {
            finish(false);
          },
        );
      } catch (error) {
        finish(false);
      }
    });
  }

  function resolveFetchImpl(options) {
    if (options && options.fetchImpl !== undefined) return options.fetchImpl;
    var win = null;
    if (options && options.window) {
      win = options.window;
    } else if (typeof window !== 'undefined' && window) {
      win = window;
    }
    // WebKit requires fetch to be called with Window as its receiver. Bind the
    // native function once instead of calling it unbound from strict mode.
    if (win && typeof win.fetch === 'function') {
      try {
        return win.fetch.bind(win);
      } catch (error) {
        return null;
      }
    }
    if (typeof fetch === 'function') {
      try {
        if (typeof globalThis !== 'undefined' && globalThis && typeof fetch.bind === 'function') {
          return fetch.bind(globalThis);
        }
      } catch (error) {}
      return fetch;
    }
    return null;
  }

  async function probeElfldr(options) {
    options = options || {};
    var fetchImpl = resolveFetchImpl(options);
    if (!fetchImpl) {
      // Do not spin when fetch is unavailable; use the bounded fallback path.
      return { ok: false, attempts: 0, probe_ok: false, error: 'elfldr_timeout', skipped: true };
    }
    var totalMs =
      options.totalTimeoutMs != null ? options.totalTimeoutMs : PROBE_TOTAL_MS;
    var intervalMs =
      options.intervalMs != null ? options.intervalMs : PROBE_INTERVAL_MS;
    var perProbeMs =
      options.probeTimeoutMs != null ? options.probeTimeoutMs : PROBE_TIMEOUT_MS;
    var deadline = now(options) + Math.max(0, totalMs);
    var attempts = 0;

    while (true) {
      var remaining = deadline - now(options);
      if (remaining <= 0) break;
      attempts += 1;
      var probeOptions = {};
      for (var key in options) {
        if (Object.prototype.hasOwnProperty.call(options, key)) probeOptions[key] = options[key];
      }
      probeOptions.probeTimeoutMs = Math.max(1, Math.min(perProbeMs, Math.max(1, Math.round(remaining))));
      var url = ELFLDR_BASE + '?probe=' + attempts;
      var ok = await probeOnce(fetchImpl, url, probeOptions);
      if (ok) return { ok: true, attempts: attempts, probe_ok: true, error: null };
      if (now(options) >= deadline) break;
      remaining = deadline - now(options);
      if (remaining <= 0) break;
      await sleepMs(Math.min(intervalMs, remaining), options);
      if (now(options) >= deadline) break;
    }
    return { ok: false, attempts: attempts, probe_ok: false, error: 'elfldr_timeout' };
  }

  async function waitForLoader(options) {
    options = options || {};
    var search = getSearch(options);
    var protocol = getProtocol(options);
    var choice = choosePayloadUri(search);
    if (!choice.ok) {
      return {
        ok: false,
        uri: null,
        probe_attempts: 0,
        probe_ok: null,
        delay_ms: 0,
        fallback: false,
        error: choice.error,
      };
    }

    if (protocol === 'http:') {
      var probe = await probeElfldr(options);
      if (probe.ok) {
        return {
          ok: true,
          uri: choice.uri,
          probe_attempts: probe.attempts,
          probe_ok: true,
          delay_ms: 0,
          fallback: false,
          error: null,
        };
      }
      // The cached page can block loopback fetch. Fall back to one bounded
      // top-level navigation instead of dead-ending the handoff.
      var probeFallbackMs = hasPldDelay(search) ? parsePldDelay(search) : DEFAULT_PROBE_FALLBACK_MS;
      await sleepMs(probeFallbackMs, options);
      return {
        ok: true,
        uri: choice.uri,
        probe_attempts: probe.attempts,
        probe_ok: false,
        delay_ms: probeFallbackMs,
        fallback: true,
        error: null,
      };
    }

    var delayMs = protocol === 'https:' ? parsePldDelay(search) : DEFAULT_OTHER_DELAY_MS;
    await sleepMs(delayMs, options);
    return {
      ok: true,
      uri: choice.uri,
      probe_attempts: 0,
      probe_ok: null,
      delay_ms: delayMs,
      fallback: false,
      error: null,
    };
  }

  function compactRow(row) {
    var data = row || {};
    var out = {
      stage: String(data.stage || 'gate'),
      ok: !!data.ok,
      entry_ms: Math.max(0, Math.round(Number(data.entry_ms) || 0)),
      handoff_ms: Math.max(0, Math.round(Number(data.handoff_ms) || 0)),
      uri: data.uri || null,
      probe_attempts: Math.max(0, Math.round(Number(data.probe_attempts) || 0)),
      probe_ok: data.probe_ok === true ? true : data.probe_ok === false ? false : null,
      error: data.error == null ? null : String(data.error),
    };
    if (data.total_ms != null) {
      out.total_ms = Math.max(0, Math.round(Number(data.total_ms) || 0));
    }
    if (data.protocol) out.protocol = String(data.protocol);
    if (data.delay_ms != null) {
      out.delay_ms = Math.max(0, Math.round(Number(data.delay_ms) || 0));
    }
    if (data.fallback != null) out.fallback = !!data.fallback;
    return out;
  }

  function resultElement(options) {
    var doc =
      options && options.document
        ? options.document
        : typeof document !== 'undefined'
          ? document
          : null;
    if (!doc || typeof doc.getElementById !== 'function') return null;
    return doc.getElementById('rs-result') || null;
  }

  function renderResult(row, options) {
    var el = resultElement(options);
    if (!el) return false;
    el.textContent = JSON.stringify(compactRow(row));
    el.hidden = false;
    return true;
  }

  function renderUncaught(error, options) {
    var el = resultElement(options);
    if (!el) return false;
    if (el.hidden === false) return false;
    var data = options || {};
    var detail = error && error.message ? error.message : String(error || 'runtime_error');
    return renderResult(
      {
        stage: data.stage || 'runtime',
        ok: false,
        entry_ms: data.entryMs != null ? data.entryMs : 0,
        handoff_ms: data.handoffMs != null ? data.handoffMs : 0,
        uri: null,
        probe_attempts: 0,
        probe_ok: null,
        error: detail,
      },
      options,
    );
  }

  function navigate(payloadUri, options) {
    var url = buildHandoffUrl(payloadUri);
    if (!url) return { ok: false, url: null, error: 'bad_pmurl' };
    var win = options && options.window ? options.window : typeof window !== 'undefined' ? window : null;
    if (!win || !win.location) return { ok: false, url: url, error: 'no_location' };
    try {
      win.location.href = url;
      return { ok: true, url: url, error: null };
    } catch (error) {
      return { ok: false, url: url, error: 'nav_failed' };
    }
  }

  async function completeHandoff(options) {
    options = options || {};
    var chainDoneMs =
      options.chainDoneMs != null ? options.chainDoneMs : now(options);
    var startMs = options.startMs != null ? options.startMs : chainDoneMs;
    var entryMs =
      options.entryMs != null
        ? options.entryMs
        : Math.max(0, Math.round(chainDoneMs - startMs));
    var protocol = getProtocol(options);
    var wait = await waitForLoader(options);
    var doneMs = now(options);
    var handoffMs = Math.max(0, Math.round(doneMs - chainDoneMs));
    var totalMs = Math.max(0, Math.round(doneMs - startMs));
    var row = {
      stage: 'handoff',
      ok: !!wait.ok,
      entry_ms: entryMs,
      handoff_ms: handoffMs,
      total_ms: totalMs,
      uri: wait.uri || null,
      probe_attempts: wait.probe_attempts || 0,
      probe_ok: wait.probe_ok === true ? true : wait.probe_ok === false ? false : null,
      protocol: protocol,
      delay_ms: wait.delay_ms || 0,
      fallback: wait.fallback === true,
      error: wait.ok ? null : wait.error || 'handoff_failed',
    };

    if (!wait.ok) {
      renderResult(row, options);
      return { ok: false, row: compactRow(row), navigated: false, url: null, error: row.error };
    }

    var url = buildHandoffUrl(wait.uri);
    if (!url) {
      row.ok = false;
      row.error = 'bad_pmurl';
      renderResult(row, options);
      return { ok: false, row: compactRow(row), navigated: false, url: null, error: row.error };
    }

    // Attempt navigation inside try; render one final row for the outcome.
    var nav = navigate(wait.uri, options);
    if (!nav.ok) {
      row.ok = false;
      row.error = nav.error || 'nav_failed';
      renderResult(row, options);
      return {
        ok: false,
        row: compactRow(row),
        navigated: false,
        url: url,
        error: row.error,
      };
    }
    renderResult(row, options);
    return { ok: true, row: compactRow(row), navigated: true, url: url, error: null };
  }

  var api = {
    DEFAULT_PM_URI: DEFAULT_PM_URI,
    UA_EXACT: UA_EXACT,
    UA_TOKEN_RE: UA_TOKEN_RE,
    MAX_PLD_DELAY_MS: MAX_PLD_DELAY_MS,
    parseQuery: parseQuery,
    parsePldDelay: parsePldDelay,
    isAllowedPmUri: isAllowedPmUri,
    choosePayloadUri: choosePayloadUri,
    uaTokenMatches: uaTokenMatches,
    checkFirmwareGate: checkFirmwareGate,
    buildHandoffUrl: buildHandoffUrl,
    resolveFetchImpl: resolveFetchImpl,
    probeElfldr: probeElfldr,
    waitForLoader: waitForLoader,
    compactRow: compactRow,
    renderResult: renderResult,
    renderUncaught: renderUncaught,
    navigate: navigate,
    completeHandoff: completeHandoff,
    now: now,
  };

  root.RSHandoff = api;
  if (typeof window !== 'undefined' && window && window !== root) {
    window.RSHandoff = api;
  }
})(typeof window !== 'undefined' && window ? window : typeof globalThis !== 'undefined' ? globalThis : this);
