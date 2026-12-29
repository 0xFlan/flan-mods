import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const INDEX_PATH = path.resolve(
  TEST_DIR,
  "../../../chains/flan-1442/entry/c0.1/index.html",
);
const html = fs.readFileSync(INDEX_PATH, "utf8");
const flat = html.replace(/\s+/g, " ");
const inlineMatch = html.match(/<script>([\s\S]*?)<\/script>/);
const inline = inlineMatch ? inlineMatch[1] : "";

const CREDIT_LINE =
  "Flanito — PS5 14.42 hybrid jailbreak — by 0xFlan · github.com/0xFlan";
const BORROWED_MARKERS = [
  "Borrowed with credit",
  "Galberik Userland 2.0",
  "Andriushka.exe",
  "MIT + credit/link",
];

function makeElement() {
  return {
    textContent: "",
    className: "",
    disabled: false,
    listeners: {},
    addEventListener(type, fn) {
      this.listeners[type] = fn;
    },
    click() {
      return this.listeners.click();
    },
  };
}

function loadPage(row) {
  const els = {
    tap: makeElement(),
    log: makeElement(),
    result: makeElement(),
    "status-text": makeElement(),
  };
  els.result.textContent = "idle";
  els["status-text"].textContent = "Ready";
  const doc = {
    getElementById(id) {
      return els[id] || null;
    },
  };
  let calls = 0;
  const win = {
    C0Entry: {
      runOnce() {
        calls += 1;
        return Promise.resolve(row);
      },
    },
  };
  new Function("window", "document", inline)(win, doc);
  return {
    els,
    get calls() {
      return calls;
    },
  };
}

const successRow = {
  schema: "rs-c0-row/2",
  registry_id: "14.42-c0.1-entry-only-r231233",
  firmware: "14.42",
  ua: "PlayStation 5/14.42",
  ua_exact: 1,
  gate_ok: 1,
  leak_ok: 1,
  oob_ok: 1,
  vtable_low12_ok: 1,
  module_base: "0x0000000012340000",
  module_base_16k_aligned: 1,
  final_ok: 1,
  winner_retained: 1,
  post_return_task: 1,
  clean_return: 1,
  health_ok: 1,
  notification_sent: 1,
  notification_counts_as_success: false,
  u_r2_read_ok: 1,
  u_r2_hex: "0x1122334455667788",
  entry_ok: 1,
  terminal_code: "RS-C0-OK",
  fail_reason: null,
  timings: { total_ms: 12.5 },
};

const failRow = {
  ...successRow,
  oob_ok: 0,
  vtable_low12_ok: 0,
  module_base_16k_aligned: 0,
  final_ok: 0,
  winner_retained: 0,
  post_return_task: 0,
  clean_return: 0,
  health_ok: 0,
  u_r2_read_ok: 0,
  u_r2_hex: null,
  entry_ok: 0,
  terminal_code: "RS-E10",
  fail_reason: "oob",
};

describe("Flanito custom C0.1 entry page", () => {
  test("is a black terminal with grey ASCII flan art and white/green logs", () => {
    expect(html).toContain("--background: #000000;");
    expect(html).toContain("--white: #f5f5f5;");
    expect(html).toContain("--green: #64e58a;");
    expect(html).toContain("--grey: #4e545c;");
    expect(html).toContain('class="flan-art"');
    expect(html).toMatch(/<pre class="flan-art"[\s\S]*?\.-"""[\s\S]*?<\/pre>/);
    const artCss = html.match(/\.flan-art \{[\s\S]*?\}/);
    expect(artCss).not.toBeNull();
    expect(artCss[0]).toContain("color: var(--grey)");
    expect(artCss[0]).toContain("position: fixed");
    expect(html).toMatch(/#log \{[\s\S]*?color: var\(--white\);/);
    expect(html).toMatch(/#result \{[\s\S]*?color: var\(--green\);/);
  });

  test("credits Flanito and only the custom chain's Galberik borrow", () => {
    expect(html).toContain(CREDIT_LINE);
    expect(html).toContain(
      "Entry chain adapted from Galberik Userland 2.0 by Andriushka.exe",
    );
    expect(html).toContain(
      "https://github.com/Andrew-dll/galberik-userland-2.0",
    );
    expect(html).toContain("see LICENSE");
    for (const marker of BORROWED_MARKERS) expect(html).toContain(marker);
    expect(html).not.toMatch(
      /el nino|breadjs|ascend|gk1899|eymenhuda|itsplk|elna00001|elfldr|payload manager/i,
    );
  });

  test("keeps the C0.1 one-tap static contract and honest scope copy", () => {
    expect((html.match(/<button\b/gi) || []).length).toBe(1);
    expect((html.match(/id="tap"/g) || []).length).toBe(1);
    expect((html.match(/<script\b/gi) || []).length).toBe(2);
    expect((html.match(/<script\b[^>]*\bsrc=/gi) || []).length).toBe(1);
    expect(html).toContain('<script src="entry.js"></script>');
    expect(html).toContain(
      '<meta name="rs-c0-registry" content="14.42-c0.1-entry-only-r231233">',
    );
    expect(inline).toContain("C0Entry.runOnce().then(function (row) {");
    expect((inline.match(/result\.textContent/g) || []).length).toBe(1);
    expect(inline).toContain("result.textContent = JSON.stringify(row);");
    expect(inline).toContain("if (used) return;");
    expect(inline).toContain("tap.disabled = true;");
    expect(flat).toContain("Flanito custom-hybrid C0.1 entry stage only.");
    expect(flat).toContain("offline tile are not built yet");
    expect(flat).toContain("does not open a manager or install a tile");
  });

  test("logs credit lines first, then seven real milestones with progress bars", async () => {
    const page = loadPage(successRow);
    const initialLines = page.els.log.textContent.split("\n");
    expect(initialLines[0]).toBe(CREDIT_LINE);
    expect(initialLines[1]).toContain("Borrowed with credit");
    for (const marker of BORROWED_MARKERS) expect(initialLines[1]).toContain(marker);

    page.els.tap.click();
    page.els.tap.click();
    await Promise.resolve();
    await Promise.resolve();

    expect(page.calls).toBe(1);
    expect(page.els.tap.disabled).toBe(true);
    const lines = page.els.log.textContent.split("\n");
    expect(lines[0]).toBe(CREDIT_LINE);
    expect(lines[1]).toContain("Galberik Userland 2.0");
    const stepLines = lines.filter((line) =>
      /^\[\/{0,12}\.{0,12}\] \d\d\/07 [✓✗] /.test(line),
    );
    expect(stepLines.length).toBe(7);
    expect(stepLines[0]).toBe(
      "[//..........] 01/07 ✓ Request accepted — one tap",
    );
    expect(stepLines[1]).toContain("02/07 ✓ Exact 14.42 UA gate");
    expect(stepLines[2]).toContain("03/07 ✓ Leak stage — heap leak");
    expect(stepLines[3]).toContain("04/07 ✓ OOB range writes");
    expect(stepLines[4]).toContain("05/07 ✓ 16 KiB module alignment");
    expect(stepLines[5]).toContain("06/07 ✓ Post-return + U+r2 readback");
    expect(stepLines[6]).toBe(
      "[////////////] 07/07 ✓ C0.1 entry stage passed — entry-only",
    );
    const joined = lines.join("\n");
    expect(joined).toContain(
      "C0.1 entry stage passed. This custom hybrid has no full chain, payload stage, or offline tile yet.",
    );
    expect(joined).toContain("No payload handoff happens here.");
    expect(joined).not.toMatch(
      /jailbreak complete|opening payload manager|cold[- ]boot|tile ready/i,
    );
    expect(page.els.result.textContent).toBe(JSON.stringify(successRow));
    expect(page.els["status-text"].textContent).toBe("C0.1 entry passed");
    expect(page.els["status-text"].className).toBe("status-ok");
  });

  test("shows failures honestly and never fakes a pass", async () => {
    const page = loadPage(failRow);
    page.els.tap.click();
    await Promise.resolve();
    await Promise.resolve();

    const joined = page.els.log.textContent;
    const lines = joined.split("\n");
    const stepLines = lines.filter((line) =>
      /^\[\/{0,12}\.{0,12}\] \d\d\/07 [✓✗] /.test(line),
    );
    expect(stepLines.length).toBe(7);
    expect(stepLines.some((line) => line.includes("03/07 ✓ Leak stage"))).toBe(true);
    expect(stepLines[3]).toContain("04/07 ✗ OOB range writes");
    expect(stepLines[6]).toBe(
      "[////////////] 07/07 ✗ C0.1 entry stage failed — RS-E10 (oob)",
    );
    expect(joined).toContain(
      "C0.1 entry stage failed: RS-E10 (oob). Stop here and restart the PS5 before another attempt.",
    );
    expect(joined).not.toContain("C0.1 entry stage passed.");
    expect(page.els["status-text"].textContent).toBe("C0.1 entry failed");
    expect(page.els["status-text"].className).toBe("status-err");
    expect(page.els.result.textContent).toBe(JSON.stringify(failRow));
  });
});
