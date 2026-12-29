import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const PAGE_DIR = path.resolve(TEST_DIR, "../../xom/jailbreak-1442/el_nino");
const HANDOFF_PATH = path.join(PAGE_DIR, "src", "rs_handoff.js");
const CORE_PATH = path.join(PAGE_DIR, "src", "core.js");
const MAIN_PATH = path.join(PAGE_DIR, "src", "main.js");
const INDEX_PATH = path.join(PAGE_DIR, "index.html");
const STYLES_PATH = path.join(PAGE_DIR, "styles.css");
const BOOT_ORIGINAL_PATH = path.join(PAGE_DIR, "src", "native", "boot.original.js");
const FR_ENTRY_PATH = path.join(PAGE_DIR, "src", "webkit", "fontranges-entry.js");

function loadHandoff(initialWindow = {}) {
  const source = fs.readFileSync(HANDOFF_PATH, "utf8");
  const win = initialWindow;
  new Function("window", "globalThis", source)(win, win);
  return { api: win.RSHandoff, win };
}

function makeDoc(events = []) {
  let writes = 0;
  const el = { hidden: true, _text: "" };
  Object.defineProperty(el, "textContent", {
    get() {
      return el._text;
    },
    set(value) {
      writes += 1;
      events.push("render");
      el._text = String(value);
    },
  });
  return {
    doc: {
      getElementById(id) {
        return id === "rs-result" ? el : null;
      },
    },
    el,
    writes: () => writes,
  };
}

function makeClock(start = 0) {
  let t = start;
  return {
    now: () => t,
    advance: (ms) => {
      t += ms;
    },
    sleep: async (ms) => {
      t += ms;
    },
  };
}

describe("firmware gate", () => {
  const { api } = loadHandoff();

  test("accepts exact PlayStation 5/14.42 token with valid boundaries", () => {
    const valid = [
      "PlayStation 5/14.42",
      "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
      "PlayStation 5/14.42 ",
      "(PlayStation 5/14.42)",
      "PlayStation 5/14.42,",
      "PlayStation 5/14.42;",
      "PlayStation 5/14.42.",
      "PlayStation 5/14.42)",
    ];
    for (const ua of valid) {
      expect(api.uaTokenMatches(ua), ua).toBe(true);
      expect(
        api.checkFirmwareGate({
          userAgent: ua,
          console: 5,
          fwVersion: "14.42",
          supportedFirmwares: ["14.42"],
        }),
        ua,
      ).toEqual({ ok: true, reason: null });
    }
  });

  test("rejects substring lookalikes and other versions", () => {
    const invalid = [
      "PlayStation 5/14.420",
      "PlayStation 5/14.42.1",
      "XPlayStation 5/14.42",
      "_PlayStation 5/14.42",
      "PlayStation 5/14.42beta",
      "PlayStation 5/14.42_1",
      "PlayStation 5/14.40",
      "PlayStation 4/14.42",
      "",
      null,
    ];
    for (const ua of invalid) {
      expect(api.uaTokenMatches(ua), String(ua)).toBe(false);
      expect(
        api.checkFirmwareGate({
          userAgent: ua,
          console: 5,
          fwVersion: "14.42",
          supportedFirmwares: ["14.42"],
        }),
        String(ua),
      ).toEqual({ ok: false, reason: "ua_token" });
    }
  });

  test("requires console 5, FW_VERSION 14.42, and supported list entry", () => {
    const ua = "Mozilla/5.0 (PlayStation 5/14.42)";
    expect(
      api.checkFirmwareGate({
        userAgent: ua,
        console: 4,
        fwVersion: "14.42",
        supportedFirmwares: ["14.42"],
      }),
    ).toEqual({ ok: false, reason: "console" });
    expect(
      api.checkFirmwareGate({
        userAgent: ua,
        console: 5,
        fwVersion: "14.420",
        supportedFirmwares: ["14.42"],
      }),
    ).toEqual({ ok: false, reason: "firmware" });
    expect(
      api.checkFirmwareGate({
        userAgent: ua,
        console: 5,
        fwVersion: "14.42",
        supportedFirmwares: ["14.40"],
      }),
    ).toEqual({ ok: false, reason: "supported" });
  });
});

describe("payload URI and query parsing", () => {
  const { api } = loadHandoff();

  test("default is the local staged autoload.elf", () => {
    expect(api.DEFAULT_PM_URI).toBe("file:/data/rs/payloads/autoload.elf");
    expect(api.choosePayloadUri("")).toEqual({
      ok: true,
      uri: "file:/data/rs/payloads/autoload.elf",
      source: "default",
      error: null,
    });
    expect(api.choosePayloadUri("?full=1")).toEqual({
      ok: true,
      uri: "file:/data/rs/payloads/autoload.elf",
      source: "default",
      error: null,
    });
  });

  test("pmurl override accepts absolute http/https/file URIs", () => {
    const https = "https://example.test/autoload.elf";
    expect(api.choosePayloadUri("?pmurl=" + encodeURIComponent(https))).toEqual({
      ok: true,
      uri: https,
      source: "pmurl",
      error: null,
    });
    const http = "http://192.168.4.10:8085/autoload.elf";
    expect(api.choosePayloadUri("?pmurl=" + encodeURIComponent(http)).uri).toBe(http);
    expect(api.choosePayloadUri("?pmurl=file%3A%2Fdata%2Felnino_autoloader%2Fautoload.elf")).toEqual({
      ok: true,
      uri: "file:/data/elnino_autoloader/autoload.elf",
      source: "pmurl",
      error: null,
    });
    expect(api.isAllowedPmUri("file:///data/autoload.elf")).toBe(true);
  });

  test("pmurl rejects javascript, data, relative, empty, and host-file URIs", () => {
    const bad = [
      "javascript:alert(1)",
      "data:text/plain,ELF",
      "payloads/autoload.elf",
      "/data/rs/payloads/autoload.elf",
      "file://console/data/autoload.elf",
      "file://",
      "file:///",
      "file:/",
      "file:////",
      "file:////data/rs/payloads/autoload.elf",
      "ftp://example.test/autoload.elf",
      "https://example.test/autoload.elf with space",
    ];
    for (const uri of bad) {
      const result = api.choosePayloadUri("?pmurl=" + encodeURIComponent(uri));
      expect(result.ok, uri).toBe(false);
      expect(result.error, uri).toBe("bad_pmurl");
      expect(api.isAllowedPmUri(uri), uri).toBe(false);
    }
    expect(api.choosePayloadUri("?pmurl=").error).toBe("bad_pmurl");
    expect(api.choosePayloadUri("?pmurl").error).toBe("bad_pmurl");
  });

  test("pmurl override keeps a literal plus sign", () => {
    expect(api.choosePayloadUri("?pmurl=http://192.168.4.10:8085/a+b.elf")).toEqual({
      ok: true,
      uri: "http://192.168.4.10:8085/a+b.elf",
      source: "pmurl",
      error: null,
    });
    expect(api.parseQuery("?pmurl=http://host/a+b.elf&x=a+b")).toEqual({
      pmurl: "http://host/a+b.elf",
      x: "a b",
    });
  });

  test("parseQuery decodes fields and parses first value", () => {
    expect(api.parseQuery("?pmurl=https%3A%2F%2Fexample.test%2Fa.elf&plddelay=250&x=a+b")).toEqual({
      pmurl: "https://example.test/a.elf",
      plddelay: "250",
      x: "a b",
    });
    expect(api.parseQuery("?pmurl=first&pmurl=second").pmurl).toBe("first");
    expect(api.parseQuery("")).toEqual({});
    expect(api.parseQuery("?pmurl=%E0%A4%A")).toEqual({});
  });

  test("plddelay defaults to 1000 and clamps to 0..10000", () => {
    expect(api.parsePldDelay("")).toBe(1000);
    expect(api.parsePldDelay("?plddelay=250")).toBe(250);
    expect(api.parsePldDelay("?plddelay=0")).toBe(0);
    expect(api.parsePldDelay("?plddelay=99999")).toBe(10000);
    expect(api.parsePldDelay("?plddelay=-50")).toBe(0);
    expect(api.parsePldDelay("?plddelay=abc")).toBe(1000);
    expect(api.parsePldDelay("?plddelay=")).toBe(1000);
  });
});

describe("handoff wait and result row", () => {
  test("native window.fetch is bound and passes the WebKit receiver check", async () => {
    const clock = makeClock(0);
    let calls = 0;
    const fakeWin = {
      fetch(url, init) {
        if (this !== fakeWin) {
          throw new TypeError("Can only call Window.fetch on instances of Window");
        }
        calls += 1;
        return Promise.resolve({});
      },
    };
    const { api } = loadHandoff(fakeWin);

    const result = await api.probeElfldr({
      window: fakeWin,
      now: clock.now,
      sleep: clock.sleep,
      totalTimeoutMs: 150,
      intervalMs: 50,
      probeTimeoutMs: 10,
    });

    expect(calls).toBe(1);
    expect(result).toEqual({ ok: true, attempts: 1, probe_ok: true, error: null });
    expect(api.resolveFetchImpl({ fetchImpl: null })).toBe(null);
  });

  test("HTTP probes until the first successful response, then navigates once", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(2500);
    const events = [];
    const { doc, el, writes } = makeDoc(events);
    const fakeWin = {
      location: {
        _href: "",
        get href() {
          return this._href;
        },
        set href(value) {
          events.push("navigate");
          this._href = value;
        },
      },
    };
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      if (calls.length < 3) throw new Error("connect refused");
      return {};
    };

    const outcome = await api.completeHandoff({
      search: "",
      protocol: "http:",
      window: fakeWin,
      document: doc,
      fetchImpl,
      now: clock.now,
      sleep: clock.sleep,
      startMs: 1000,
      chainDoneMs: 2500,
      entryMs: 1500,
      totalTimeoutMs: 5000,
      intervalMs: 50,
      probeTimeoutMs: 100,
    });

    expect(calls.length).toBe(3);
    expect(calls[0].url).toBe("http://127.0.0.1:9021/?probe=1");
    expect(calls[1].url).toBe("http://127.0.0.1:9021/?probe=2");
    expect(calls[2].url).toBe("http://127.0.0.1:9021/?probe=3");
    for (const call of calls) {
      expect(call.init.mode).toBe("no-cors");
      expect(call.init.cache).toBe("no-store");
      expect(call.init.signal).toBeTruthy();
    }

    const expectedUrl =
      "http://127.0.0.1:9021/?uri=" +
      encodeURIComponent("file:/data/rs/payloads/autoload.elf");
    expect(outcome.ok).toBe(true);
    expect(outcome.navigated).toBe(true);
    expect(outcome.url).toBe(expectedUrl);
    expect(fakeWin.location.href).toBe(expectedUrl);
    expect(writes()).toBe(1);
    expect(el.hidden).toBe(false);
    expect(events).toEqual(["navigate", "render"]);

    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "handoff",
      ok: true,
      entry_ms: 1500,
      handoff_ms: 100,
      total_ms: 1600,
      uri: "file:/data/rs/payloads/autoload.elf",
      probe_attempts: 3,
      probe_ok: true,
      protocol: "http:",
      delay_ms: 0,
      fallback: false,
      error: null,
    });
  });

  test("HTTP probe timeout falls back to one navigation and records probe failure", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(500);
    const { doc, el, writes } = makeDoc();
    const fakeWin = { location: { href: "about:blank" } };
    let fetchCalls = 0;

    const outcome = await api.completeHandoff({
      search: "",
      protocol: "http:",
      window: fakeWin,
      document: doc,
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error("connect refused");
      },
      now: clock.now,
      sleep: clock.sleep,
      startMs: 0,
      chainDoneMs: 500,
      entryMs: 500,
      totalTimeoutMs: 150,
      intervalMs: 50,
      probeTimeoutMs: 10,
    });

    const expectedUrl =
      "http://127.0.0.1:9021/?uri=" +
      encodeURIComponent("file:/data/rs/payloads/autoload.elf");
    expect(fetchCalls).toBe(3);
    expect(outcome.ok).toBe(true);
    expect(outcome.error).toBe(null);
    expect(outcome.navigated).toBe(true);
    expect(outcome.url).toBe(expectedUrl);
    expect(fakeWin.location.href).toBe(expectedUrl);
    expect(writes()).toBe(1);
    expect(el.hidden).toBe(false);

    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "handoff",
      ok: true,
      entry_ms: 500,
      handoff_ms: 650,
      total_ms: 1150,
      uri: "file:/data/rs/payloads/autoload.elf",
      probe_attempts: 3,
      probe_ok: false,
      protocol: "http:",
      delay_ms: 500,
      fallback: true,
      error: null,
    });
  });

  test("HTTP fallback uses plddelay and missing fetch does not spin", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(0);
    const { doc, el, writes } = makeDoc();
    const fakeWin = { location: { href: "about:blank" } };
    const sleeps = [];

    const outcome = await api.completeHandoff({
      search: "?plddelay=75",
      protocol: "http:",
      window: fakeWin,
      document: doc,
      fetchImpl: null,
      now: clock.now,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock.advance(ms);
      },
    });

    expect(sleeps).toEqual([75]);
    expect(outcome.ok).toBe(true);
    expect(outcome.navigated).toBe(true);
    expect(writes()).toBe(1);
    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "handoff",
      ok: true,
      probe_attempts: 0,
      probe_ok: false,
      delay_ms: 75,
      fallback: true,
      error: null,
    });
  });

  test("each probe timeout is capped by the remaining probe budget", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(0);
    const delays = [];
    const never = () => new Promise(() => {});
    const result = await api.probeElfldr({
      fetchImpl: never,
      now: clock.now,
      sleep: clock.sleep,
      totalTimeoutMs: 150,
      intervalMs: 50,
      setTimeoutImpl: (fn, ms) => {
        delays.push(ms);
        fn();
        return delays.length;
      },
      clearTimeoutImpl: () => {},
    });
    expect(result.ok).toBe(false);
    expect(result.attempts).toBe(3);
    expect(delays).toEqual([150, 100, 50]);
    for (const delay of delays) expect(delay).toBeLessThanOrEqual(150);
  });

  test("navigation failure renders one final failure row", async () => {
    const { api } = loadHandoff();
    const { doc, el, writes } = makeDoc();
    const fakeWin = {
      location: {
        get href() {
          return "page";
        },
        set href(_value) {
          throw new Error("blocked");
        },
      },
    };
    const outcome = await api.completeHandoff({
      search: "",
      protocol: "https:",
      window: fakeWin,
      document: doc,
      now: () => 0,
      sleep: async () => {},
      startMs: 0,
      chainDoneMs: 0,
      entryMs: 0,
    });
    expect(outcome.ok).toBe(false);
    expect(outcome.error).toBe("nav_failed");
    expect(outcome.navigated).toBe(false);
    expect(writes()).toBe(1);
    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "handoff",
      ok: false,
      error: "nav_failed",
      probe_attempts: 0,
    });
  });

  test("uncaught error renderer does not overwrite an existing row", () => {
    const { api } = loadHandoff();
    const { doc, el, writes } = makeDoc();
    const first = api.renderUncaught(new Error("boom"), {
      document: doc,
      stage: "chain",
      entryMs: 123,
      handoffMs: 4,
    });
    expect(first).toBe(true);
    expect(writes()).toBe(1);
    expect(el.hidden).toBe(false);
    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "chain",
      ok: false,
      entry_ms: 123,
      handoff_ms: 4,
      probe_attempts: 0,
      probe_ok: null,
      error: "boom",
    });
    const second = api.renderUncaught(new Error("later"), { document: doc });
    expect(second).toBe(false);
    expect(writes()).toBe(1);
    expect(JSON.parse(el.textContent).error).toBe("boom");
  });

  test("HTTPS skips loopback fetch, waits plddelay, and navigates", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(2000);
    const { doc, el, writes } = makeDoc();
    const fakeWin = { location: { href: "" } };
    const sleeps = [];
    let fetchCalls = 0;

    const outcome = await api.completeHandoff({
      search: "?plddelay=250",
      protocol: "https:",
      window: fakeWin,
      document: doc,
      fetchImpl: async () => {
        fetchCalls += 1;
        return {};
      },
      now: clock.now,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock.advance(ms);
      },
      startMs: 1000,
      chainDoneMs: 2000,
      entryMs: 1000,
    });

    expect(fetchCalls).toBe(0);
    expect(sleeps).toEqual([250]);
    const expectedUrl =
      "http://127.0.0.1:9021/?uri=" +
      encodeURIComponent("file:/data/rs/payloads/autoload.elf");
    expect(outcome.ok).toBe(true);
    expect(outcome.navigated).toBe(true);
    expect(outcome.url).toBe(expectedUrl);
    expect(fakeWin.location.href).toBe(expectedUrl);
    expect(writes()).toBe(1);

    const row = JSON.parse(el.textContent);
    expect(row).toMatchObject({
      stage: "handoff",
      ok: true,
      entry_ms: 1000,
      handoff_ms: 250,
      total_ms: 1250,
      uri: "file:/data/rs/payloads/autoload.elf",
      probe_attempts: 0,
      probe_ok: null,
      protocol: "https:",
      delay_ms: 250,
      error: null,
    });
  });

  test("non-HTTP non-HTTPS protocols use the short fallback delay", async () => {
    const { api } = loadHandoff();
    const clock = makeClock(0);
    const sleeps = [];
    const wait = await api.waitForLoader({
      search: "?plddelay=9999",
      protocol: "file:",
      now: clock.now,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock.advance(ms);
      },
    });
    expect(sleeps).toEqual([1000]);
    expect(wait.ok).toBe(true);
    expect(wait.probe_attempts).toBe(0);
    expect(wait.probe_ok).toBe(null);
    expect(wait.delay_ms).toBe(1000);
  });

  test("bad pmurl stops with failure row and no probe or navigation", async () => {
    const { api } = loadHandoff();
    const { doc, el, writes } = makeDoc();
    const fakeWin = { location: { href: "about:blank" } };
    let fetchCalls = 0;
    const outcome = await api.completeHandoff({
      search: "?pmurl=javascript%3Aalert(1)",
      protocol: "http:",
      window: fakeWin,
      document: doc,
      fetchImpl: async () => {
        fetchCalls += 1;
        return {};
      },
      now: () => 10,
      sleep: async () => {},
    });
    expect(fetchCalls).toBe(0);
    expect(outcome.ok).toBe(false);
    expect(outcome.error).toBe("bad_pmurl");
    expect(outcome.navigated).toBe(false);
    expect(fakeWin.location.href).toBe("about:blank");
    expect(writes()).toBe(1);
    const row = JSON.parse(el.textContent);
    expect(row.error).toBe("bad_pmurl");
    expect(row.stage).toBe("handoff");
    expect(row.ok).toBe(false);
  });

  test("navigation URL shape and top-level assignment", () => {
    const { api } = loadHandoff();
    expect(api.buildHandoffUrl("file:/data/rs/payloads/autoload.elf")).toBe(
      "http://127.0.0.1:9021/?uri=file%3A%2Fdata%2Frs%2Fpayloads%2Fautoload.elf",
    );
    expect(api.buildHandoffUrl("javascript:alert(1)")).toBe(null);

    const fakeWin = { location: { href: "page" } };
    const nav = api.navigate("file:/data/rs/payloads/autoload.elf", { window: fakeWin });
    expect(nav.ok).toBe(true);
    expect(fakeWin.location.href).toBe(
      "http://127.0.0.1:9021/?uri=file%3A%2Fdata%2Frs%2Fpayloads%2Fautoload.elf",
    );
  });
});

describe("static page checks", () => {
  const index = fs.readFileSync(INDEX_PATH, "utf8");
  const main = fs.readFileSync(MAIN_PATH, "utf8");
  const handoff = fs.readFileSync(HANDOFF_PATH, "utf8");
  const styles = fs.readFileSync(STYLES_PATH, "utf8");
  const bootOriginal = fs.readFileSync(BOOT_ORIGINAL_PATH, "utf8");
  const fontrangesEntry = fs.readFileSync(FR_ENTRY_PATH, "utf8");

  test("no remote defaults or network telemetry references", () => {
    for (const text of [index, main, handoff]) {
      expect(text).not.toContain("breadjs.github.io");
      expect(text).not.toContain("raw.githubusercontent.com");
      expect(text).not.toContain("sendBeacon");
      expect(text).not.toContain("/beacon/");
    }
    expect(index).not.toMatch(/https?:\/\//);
    expect(main).not.toMatch(/https?:\/\//);
    expect(handoff).not.toContain("https://");
  });

  test("index loads local helpers before main and has one result row", () => {
    expect(index).toContain("<title>El Nino 14.42 Full Jailbreak — interim baseline</title>");
    expect(index).toContain('id="rs-result"');
    expect(index).toContain('class="rs-result"');
    const helperPos = index.indexOf("load('src/rs_handoff.js'");
    const mainPos = index.indexOf("load('src/main.js')");
    expect(helperPos).toBeGreaterThan(-1);
    expect(mainPos).toBeGreaterThan(helperPos);
    expect((index.match(/id="rs-result"/g) || []).length).toBe(1);
    expect(index).not.toContain("FALLBACK");
    expect(index).toContain("BreadJS");
    expect(index).toContain("Ascend");
    expect(index).toContain("GK1899");
    expect(styles).toContain(".rs-result[hidden]");
  });

  test("interim El Nino baseline identity, credits, and generic terminal styling", () => {
    expect(index).toContain("El Nino 14.42");
    expect(index).toContain("interim baseline");
    expect(index).toContain("Full Jailbreak");
    expect(index).toContain("BreadJS");
    expect(index).toContain("Ascend");
    expect(index).toContain("GK1899");
    expect(index).toContain("GPL-3.0");
    expect(index).toContain("eymenhuda");
    expect(index).toContain("itsPLK");
    expect(index).toContain("ps5-payload-dev");
    expect(index).not.toContain("Flanito");
    expect(index).not.toContain("flan-art");
    expect(index).not.toContain("0xFlan");
    expect(index).not.toContain("github.com/0xFlan");
    expect(index).not.toContain("hybrid jailbreak");
    expect(index).not.toContain("project-logo.png");
    expect(styles).not.toContain("Flanito");
    expect(styles).not.toContain(".flan-art");
    expect(styles).not.toContain("--grey: #4b5058");
    expect(styles).toContain("--background: #0b1220");
    expect(styles).toContain("#console .log-credit");
    expect(styles).toContain("#console .log-borrowed");
    expect(styles).toContain("#console .log-step");
    expect(styles).toContain("#console .log-info");
    expect(styles).toContain("#console .log-err");
    expect(main).not.toContain("Flanito");
    expect(main).not.toContain("flan-art");
  });

  test("completion copy opens Payload Manager and explains the offline cold-boot tile", () => {
    expect(main).toContain("opening Payload Manager (autoload.elf)");
    expect(main).toContain("Jailbreak complete — opening Payload Manager.");
    expect(main).toContain("The El Nino 14.42 interim baseline is handing off to the local autoloader");
    expect(main).toContain("After a restart, tap the ELNA00001 offline cold-boot tile to run this baseline again.");
    expect(main.indexOf("Next restart: tap the ELNA00001 offline cold-boot tile")).toBeGreaterThan(-1);
    expect(main).not.toContain("Flanito");
    expect(main).not.toContain("ElNino rode");
    expect(main).toContain("RSHandoff.completeHandoff");
  });

  test("main uses exact gate and handoff module without the old remote block", () => {
    expect(main).toContain("RSHandoff.checkFirmwareGate");
    expect(main).toContain("RSHandoff.choosePayloadUri");
    expect(main).toContain("RSHandoff.completeHandoff");
    expect(main).toContain("fontranges_main()");
    expect(main).toContain("fw_gate:");
    expect(main).toContain("renderResult");
    expect(main).toContain("renderUncaught");
    expect(main).toContain("rs_report_uncaught");
    expect(main).not.toContain("pldmgr_v0.6.6.elf");
    expect(main).not.toContain("window.location.href = dest");
    expect(main).not.toContain("location.reload");
    expect(main).toContain("src/native/boot.fast.js");
    expect(main).not.toContain("src/native/boot.original.js");
  });

  test("debug/full/slow native paths are rejected before chain load", () => {
    const helperMatch = main.match(/function rs_debugNativePathRequested\(search\) \{[\s\S]*?\n\}/);
    expect(helperMatch).not.toBeNull();
    const debugRequested = new Function(
      `${helperMatch[0]}\nreturn rs_debugNativePathRequested;`,
    )();
    for (const query of [
      "?full=1",
      "?debug=1",
      "?slow=1",
      "?x=1&full=1",
      "?debug=1&plddelay=1",
    ]) {
      expect(debugRequested(query), query).toBe(true);
    }
    expect(debugRequested("")).toBe(false);
    expect(debugRequested("?pmurl=file%3A%2Fdata%2Frs%2Fpayloads%2Fautoload.elf")).toBe(false);
    expect(debugRequested("?plddelay=1500")).toBe(false);
    expect(debugRequested("?full=0")).toBe(false);
    expect(main).toContain("debug_path_unsupported");
    const guardPos = main.indexOf("rs_debugNativePathRequested(window.location.search)");
    const chainPos = main.indexOf("src/firmware/offsets/");
    expect(guardPos).toBeGreaterThan(-1);
    expect(chainPos).toBeGreaterThan(guardPos);
    expect(main).toContain("await load_script('src/native/boot.fast.js');");
  });

  test("script URLs stay exact for AppCache; no cache-busting query strings", () => {
    for (const text of [index, main]) {
      expect(text).not.toContain("cacheBust");
      expect(text).not.toContain("CACHE_TAG");
      expect(text).not.toContain("?v=");
      expect(text).not.toContain("Date.now()");
    }
    expect(bootOriginal).not.toContain("src/poc/payload.js?v=");
    expect(bootOriginal).toContain("load_script('src/poc/payload.js')");
    expect(main).toContain("script.src = src;");
    expect(index).toContain("script.src = src;");
    expect(index).not.toContain("src + ");
  });

  test("main gates before chain and stops chain failure before handoff", () => {
    const gatePos = main.indexOf("RSHandoff.checkFirmwareGate");
    const payloadPos = main.indexOf("RSHandoff.choosePayloadUri");
    const chainPos = main.indexOf("src/firmware/offsets/");
    const failPos = main.indexOf("if (!result.ok)");
    const handoffPos = main.indexOf("RSHandoff.completeHandoff");
    expect(gatePos).toBeGreaterThan(-1);
    expect(payloadPos).toBeGreaterThan(gatePos);
    expect(chainPos).toBeGreaterThan(payloadPos);
    expect(failPos).toBeGreaterThan(chainPos);
    expect(handoffPos).toBeGreaterThan(failPos);
    expect(main).not.toContain("3000");
    expect(main).toContain("rs_report_uncaught");
  });

  test("failure paths set Failed and hide the success banner", () => {
    const chainFailStart = main.indexOf("if (!result.ok) {");
    const chainFailEnd = main.indexOf("show_success();", chainFailStart);
    expect(chainFailStart).toBeGreaterThan(-1);
    expect(chainFailEnd).toBeGreaterThan(chainFailStart);
    expect(main.slice(chainFailStart, chainFailEnd)).toContain("set_status('Failed');");

    const handoffFailStart = main.indexOf("if (!outcome.ok) {");
    const handoffFailEnd = main.indexOf("logger.info(`via elfldr:", handoffFailStart);
    expect(handoffFailStart).toBeGreaterThan(-1);
    expect(handoffFailEnd).toBeGreaterThan(handoffFailStart);
    const handoffFailBlock = main.slice(handoffFailStart, handoffFailEnd);
    expect(handoffFailBlock).toContain("hide_success();");
    expect(handoffFailBlock).toContain("set_status('Failed');");
    expect(main).toContain("function hide_success()");
    expect(main).toContain("el.hidden = true;");
  });

  test("unsupported firmware gate logs without the PS5 restart notice", () => {
    const gateStart = main.indexOf("if (!gate.ok) {");
    const gateEnd = main.indexOf("show_firmware(FW_VERSION, true);");
    expect(gateStart).toBeGreaterThan(-1);
    expect(gateEnd).toBeGreaterThan(gateStart);
    const gateBlock = main.slice(gateStart, gateEnd);
    expect(gateBlock).toContain("logger.info(");
    expect(gateBlock).not.toContain("logger.error(");
  });

  test("no dead absolute-root /hb.js worker reference remains", () => {
    expect(fontrangesEntry).not.toContain("/hb.js");
    expect(fontrangesEntry).not.toContain("new Worker(");
  });

  test("inline scripts and local JS files parse", () => {
    expect(() => new Function(handoff)).not.toThrow();
    expect(() => new Function(main)).not.toThrow();
    const match = index.match(/<script>([\s\S]*?)<\/script>/);
    expect(match).toBeTruthy();
    expect(() => new Function(match[1])).not.toThrow();
  });
});

describe("El Nino interim baseline credit header and milestone logs", () => {
  const coreSource = fs.readFileSync(CORE_PATH, "utf8");

  function makeLogDoc() {
    const nodes = [];
    const consoleEl = {
      append(...args) {
        for (const arg of args) nodes.push({ className: "", textContent: String(arg) });
      },
      appendChild(node) {
        nodes.push({ className: node.className, textContent: node.textContent });
      },
      scrollTop: 0,
      scrollHeight: 0,
    };
    const banners = {
      "restart-banner": { hidden: true },
      "success-banner": { hidden: true, innerHTML: "" },
    };
    const doc = {
      getElementById(id) {
        if (id === "console") return consoleEl;
        return banners[id] || null;
      },
      createElement() {
        return { className: "", textContent: "" };
      },
    };
    return { doc, nodes, consoleEl, banners };
  }

  function loadBaselineCore(doc) {
    const fakeDoc = doc || { getElementById() { return null; } };
    const fn = new Function(
      "navigator",
      "document",
      `${coreSource}\nreturn { version, logger, screen_step, SCREEN_STEPS, SCREEN_LABELS, getFwVersion: () => FW_VERSION };`,
    );
    return fn({ userAgent: "Mozilla/5.0 (PlayStation 5/14.42)" }, fakeDoc);
  }

  test("logger.init always writes El Nino interim baseline credit lines first", () => {
    const { doc, nodes } = makeLogDoc();
    const { version, logger } = loadBaselineCore(doc);
    logger.init();
    version.init();
    logger.info("Detected PS5 firmware 14.42 — supported.");

    expect(nodes.length).toBeGreaterThanOrEqual(3);
    const first = nodes[0];
    const second = nodes[1];
    expect(first.className).toBe("log-credit");
    expect(first.textContent).toBe("El Nino 14.42 Full Jailbreak — interim baseline — El Nino chain by BreadJS, Ascend & GK1899 (GPL-3.0)\n");
    expect(second.className).toBe("log-borrowed");
    for (const credit of ["Components:", "autoloader by eymenhuda", "Payload Manager by itsPLK", "elfldr by ps5-payload-dev"]) {
      expect(second.textContent).toContain(credit);
    }
    expect(nodes[2].className).toBe("log-info");
    expect(nodes[2].textContent).toContain("Detected PS5 firmware 14.42");
    // Routine detail stays out of the terminal.
    expect(nodes.some((node) => node.textContent.includes("Agent:"))).toBe(false);
    expect(nodes.some((node) => node.textContent.includes("Flanito"))).toBe(false);

    logger.init();
    expect(nodes.filter((node) => node.textContent.includes("El Nino 14.42 Full Jailbreak")).length).toBe(1);
  });

  test("screen_step shows simple curated milestones once", () => {
    const { doc, nodes } = makeLogDoc();
    const { logger, screen_step, SCREEN_LABELS } = loadBaselineCore(doc);
    expect(SCREEN_LABELS.length).toBe(22);
    logger.init();
    screen_step("LOAD_ENTER", "");
    screen_step("LOAD_ENTER", "");
    screen_step("STRING_SCAN", "ok");
    screen_step("UNKNOWN_INTERNAL_EVENT", "ignored");
    screen_step("RESOLVE", "ok");

    const stepNodes = nodes.slice(2);
    expect(stepNodes.length).toBe(3);
    for (const node of stepNodes) expect(node.className).toBe("log-step");
    expect(stepNodes[0].textContent).toBe("✓ WebKit: bootstrap\n");
    expect(stepNodes[1].textContent).toBe("✓ WebKit: heap groom\n");
    expect(stepNodes[2].textContent).toBe("✓ WebKit: R/W primitive ready\n");
    for (const node of stepNodes) {
      expect(node.textContent).not.toContain("[/");
      expect(node.textContent).not.toContain("....");
    }
  });

  test("milestone failures stay red and trigger the restart banner", () => {
    const { doc, nodes, banners } = makeLogDoc();
    const { logger, screen_step } = loadBaselineCore(doc);
    logger.init();
    screen_step("ABORT", "boom");
    const last = nodes[nodes.length - 1];
    expect(last.className).toBe("log-err");
    expect(last.textContent).toContain("✗");
    expect(last.textContent).toContain("boom");
    expect(banners["restart-banner"].hidden).toBe(false);
  });
});

describe("version init and unsupported user agent gate", () => {
  const coreSource = fs.readFileSync(CORE_PATH, "utf8");

  function loadCore(userAgent, doc) {
    const fakeDoc = doc || { getElementById() { return null; } };
    const fn = new Function(
      "navigator",
      "document",
      `${coreSource}\nreturn { version, logger, getFwVersion: () => FW_VERSION };`,
    );
    return fn({ userAgent }, fakeDoc);
  }

  test("unsupported UA logs through the gate path without the restart banner", () => {
    const banner = { hidden: true };
    const consoleEl = {
      lines: [],
      append(...args) { this.lines.push(...args); },
      appendChild(node) { this.lines.push(node); },
      scrollTop: 0,
      scrollHeight: 0,
    };
    const doc = {
      getElementById(id) {
        if (id === "console") return consoleEl;
        if (id === "restart-banner") return banner;
        return null;
      },
      createElement() {
        return { className: "", textContent: "" };
      },
    };
    const ua = "Mozilla/5.0 (X11; Linux x86_64)";
    const { version, logger, getFwVersion } = loadCore(ua, doc);
    logger.init();
    expect(() => version.init()).not.toThrow();
    expect(version.console).toBeUndefined();
    expect(version.major).toBeUndefined();
    expect(version.minor).toBeUndefined();
    expect(getFwVersion()).toBe("");

    logger.info("Firmware unknown is not supported by this build.");
    logger.info("Target firmware gate failed: fw_gate:ua_token. Only PS5 14.42 is supported.");
    expect(banner.hidden).toBe(true);

    const { api } = loadHandoff();
    expect(api.checkFirmwareGate({
      userAgent: ua,
      console: version.console,
      fwVersion: getFwVersion(),
      supportedFirmwares: ["14.42"],
    })).toEqual({ ok: false, reason: "ua_token" });
  });

  test("exact PS5 14.42 still parses and 14.420 still fails the gate", () => {
    const valid = loadCore("Mozilla/5.0 (PlayStation 5/14.42)");
    expect(valid.version.init()).toBe(true);
    expect(valid.version.console).toBe(5);
    expect(valid.getFwVersion()).toBe("14.42");

    const { api } = loadHandoff();
    expect(api.checkFirmwareGate({
      userAgent: "Mozilla/5.0 (PlayStation 5/14.42)",
      console: valid.version.console,
      fwVersion: valid.getFwVersion(),
      supportedFirmwares: ["14.42"],
    })).toEqual({ ok: true, reason: null });

    const lookalike = loadCore("PlayStation 5/14.420");
    expect(() => lookalike.version.init()).not.toThrow();
    expect(api.checkFirmwareGate({
      userAgent: "PlayStation 5/14.420",
      console: lookalike.version.console,
      fwVersion: lookalike.getFwVersion(),
      supportedFirmwares: ["14.42"],
    })).toEqual({ ok: false, reason: "ua_token" });
  });
});
