// Visual check of every page: screenshots + hard assertions (no CSP/console errors, no
// oversized icons, no horizontal overflow). Usage: node shots.js <app-url-with-#t=token> <out-dir>
// Env: PW_CHANNEL=msedge (Windows CI uses the installed Edge), SHOT_SCALE (default 1).
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const [url, out] = process.argv.slice(2);
const VIEWS = ["chat", "dashboard", "findings", "tasks", "monitor", "reports", "history", "audit", "settings"];
const problems = [];
// page.waitForFunction evaluates its predicate with eval(), which the app's strict CSP
// (no 'unsafe-eval') blocks in Edge. Poll with page.evaluate (CDP callFunctionOn) instead.
async function until(page, fn, timeout) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await page.evaluate(fn)) return true;
    await page.waitForTimeout(500);
  }
  throw new Error("timed out after " + timeout + " ms");
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {});
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: Number(process.env.SHOT_SCALE || 1) });
  const page = await ctx.newPage();
  page.on("console", (m) => { if (m.type() === "error") problems.push("console: " + m.text()); });
  page.on("pageerror", (e) => problems.push("pageerror: " + e.message));
  const shot = async (name) => {
    await page.waitForTimeout(350);
    const bad = await page.evaluate(() => {
      const out2 = [];
      for (const s of document.querySelectorAll("svg")) {
        const r = s.getBoundingClientRect();
        if (r.width > 48 || r.height > 48) out2.push(`svg ${Math.round(r.width)}x${Math.round(r.height)} in ${s.parentElement.className}`);
      }
      if (document.documentElement.scrollWidth > window.innerWidth + 1) out2.push("horizontal overflow");
      return out2;
    });
    bad.forEach((b) => problems.push(`${name}: ${b}`));
    await page.screenshot({ path: path.join(out, name + ".png") });
    console.log("shot", name, bad.length ? "PROBLEMS " + bad.join("; ") : "ok");
  };
  const nav = async (view) => { await page.click(`#nav button:nth-child(${VIEWS.indexOf(view) + 1})`); await page.waitForTimeout(600); };

  await page.goto(url);
  await page.waitForSelector("#nav button");
  await page.waitForTimeout(800);
  if (!(await page.$("#runpanel .rp-head"))) await page.click("#model-pill");
  await page.waitForSelector("#runpanel .rp-head");
  await nav("chat");
  await shot("01-chat-welcome");

  // a real agent turn: tool call + streamed answer
  await page.fill("#composer", process.env.SHOT_PROMPT || "Scan semua folder yang terdaftar lalu jelaskan apa yang harus aku perbaiki dulu.");
  await page.keyboard.press("Enter");
  await until(page, () => {
    const last = [...document.querySelectorAll(".msg")].pop();
    const m = last && last.querySelector(".meta");
    return !!((m && m.textContent.trim().length > 0) || (last && last.querySelector(".callout.bad, .refusal")));
  }, Number(process.env.SHOT_TIMEOUT || 900000));
  const agentErr = await page.evaluate(() => { const b = [...document.querySelectorAll(".msg")].pop().querySelector(".callout.bad"); return b ? b.textContent : ""; });
  if (agentErr) problems.push("agent turn failed: " + agentErr);
  await page.evaluate(() => { const b = document.getElementById("messages"); b.scrollTop = 0; });
  await shot("02-chat-agent-tools");
  await page.evaluate(() => { const b = document.getElementById("messages"); b.scrollTop = b.scrollHeight; });
  await shot("03-chat-agent-answer");

  await page.click("#runpanel .rp-head .icon-btn");
  let i = 4;
  for (const v of VIEWS.slice(1)) { await nav(v); await shot(String(i++).padStart(2, "0") + "-" + v); }

  await nav("findings");
  const row = await page.$("#view tr.click, #view .row");
  if (row) {
    await row.click();
    await page.waitForSelector("#drawer:not(.hidden)");
    const ai = await page.$("#drawer button:has-text('AI')");
    if (ai) {
      await ai.click();
      await until(page, () => { const c = document.querySelector("#drawer .ai-card"); return !!(c && !c.querySelector(".progress")); },
        Number(process.env.SHOT_TIMEOUT || 900000)).catch(() => problems.push("AI triage did not finish"));
      await page.evaluate(() => { const d = document.getElementById("drawer"); d.scrollTop = d.scrollHeight; });
    }
    await shot(String(i++).padStart(2, "0") + "-finding-drawer");
    await page.keyboard.press("Escape");
  }
  await page.click("#nav-toggle");
  await nav("chat");
  await shot(String(i++).padStart(2, "0") + "-nav-collapsed");
  await page.click("#nav-toggle");

  await browser.close();
  fs.writeFileSync(path.join(out, "problems.json"), JSON.stringify(problems, null, 2));
  if (problems.length) { console.error("UI PROBLEMS:\n" + problems.join("\n")); process.exit(1); }
  console.log("all pages ok");
})().catch((e) => { console.error(e); process.exit(2); });
