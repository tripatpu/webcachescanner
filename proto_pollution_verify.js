#!/usr/bin/env node
/**
 * proto_pollution_verify.js
 * -------------------------
 * Confirms (or rejects) CLIENT-SIDE prototype pollution candidates the RIGHT way:
 * it loads each PoC URL in a real headless Chromium and checks whether the gadget
 * key actually landed on Object.prototype at runtime -- NOT whether the payload is
 * "reflected" in the HTML (reflection is the wrong signal and produces false positives).
 *
 * It auto-extracts the gadget key/value from common payload shapes in the URL:
 *     __proto__[KEY]=VALUE
 *     constructor[prototype][KEY]=VALUE
 *     ?__proto__.KEY=VALUE   (dot notation)
 * then verifies:  Object.prototype[KEY] === VALUE   (a clean-object read).
 *
 * Only URLs that TRULY pollute the prototype are written to confirmed_pp.txt.
 *
 * Setup (Kali):
 *     npm init -y
 *     npm i playwright
 *     npx playwright install chromium
 *
 * Run:
 *     node proto_pollution_verify.js pp_candidates.txt
 *     node proto_pollution_verify.js pp_candidates.txt --timeout 20000 --headful
 *
 * Input: one candidate PoC URL per line (the tool's "poc:" URLs).
 *
 * LEGAL: only test targets you are authorized to assess.
 */

const fs = require('fs');
const { chromium } = require('playwright');

// ------------------------------------------------------------------ args
const argv = process.argv.slice(2);
const infile = argv.find(a => !a.startsWith('--'));
const getOpt = (name, def) => {
  const i = argv.indexOf(name);
  return i !== -1 && argv[i + 1] ? argv[i + 1] : def;
};
const TIMEOUT = parseInt(getOpt('--timeout', '20000'), 10);
const HEADFUL = argv.includes('--headful');
const OUT_CONFIRMED = 'confirmed_pp.txt';
const OUT_FALSEPOS  = 'falsepositive_pp.txt';

if (!infile || !fs.existsSync(infile)) {
  console.error('Usage: node proto_pollution_verify.js <urls.txt> [--timeout ms] [--headful]');
  process.exit(1);
}

// ------------------------------------------------------------ payload parse
// Pull every (key,value) gadget pair the payload is trying to set on the prototype.
function extractGadgets(rawUrl) {
  const url = decodeURIComponent(rawUrl);
  const pairs = [];
  const patterns = [
    /__proto__\[([^\]]+)\]=([^&\s]+)/g,                      // __proto__[key]=val
    /constructor\[prototype\]\[([^\]]+)\]=([^&\s]+)/g,        // constructor[prototype][key]=val
    /__proto__\.([A-Za-z0-9_$]+)=([^&\s]+)/g,                 // __proto__.key=val (dot)
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(url)) !== null) {
      pairs.push({ key: m[1], value: decodeURIComponent(m[2]) });
    }
  }
  // de-dup
  const seen = new Set();
  return pairs.filter(p => {
    const k = p.key + '=' + p.value;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  });
}

// ------------------------------------------------------------------- main
(async () => {
  const urls = fs.readFileSync(infile, 'utf8')
    .split('\n').map(s => s.trim())
    .filter(s => s && !s.startsWith('#') && /^https?:\/\//i.test(s));

  const browser = await chromium.launch({ headless: !HEADFUL });
  const confirmed = [];
  const falsepos  = [];

  for (const url of urls) {
    const gadgets = extractGadgets(url);
    if (gadgets.length === 0) {
      console.log(`[skip] no __proto__/constructor gadget in URL: ${url}`);
      continue;
    }

    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    let confirmedHere = false;
    let details = [];

    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: TIMEOUT });
      // Give client JS a moment to parse the query string / run routers.
      await page.waitForTimeout(1500);

      for (const g of gadgets) {
        // Read the gadget off a FRESH empty object's prototype chain -> true pollution.
        const polluted = await page.evaluate(
          ({ k, v }) => {
            try {
              const viaProto = Object.prototype[k];
              const viaEmpty = ({})[k];
              return {
                onProto: viaProto,
                onEmpty: viaEmpty,
                match: viaEmpty === v || String(viaProto) === v,
              };
            } catch (e) { return { error: String(e) }; }
          },
          { k: g.key, v: g.value }
        );
        if (polluted && polluted.match) {
          confirmedHere = true;
          details.push(`${g.key}=${g.value} -> Object.prototype.${g.key}="${polluted.onEmpty}"`);
        }
      }
    } catch (e) {
      console.log(`[err ] ${url} :: ${e.message}`);
    } finally {
      await context.close();
    }

    if (confirmedHere) {
      console.log(`[CONFIRMED] ${url}`);
      details.forEach(d => console.log(`            ${d}`));
      confirmed.push(url + '   # ' + details.join(' | '));
    } else {
      console.log(`[FALSE POS] ${url}  (gadget never reached Object.prototype)`);
      falsepos.push(url);
    }
  }

  await browser.close();
  fs.writeFileSync(OUT_CONFIRMED, confirmed.join('\n') + (confirmed.length ? '\n' : ''));
  fs.writeFileSync(OUT_FALSEPOS,  falsepos.join('\n')  + (falsepos.length ? '\n' : ''));
  console.log('\n============================================================');
  console.log(`Confirmed prototype pollution : ${confirmed.length}  -> ${OUT_CONFIRMED}`);
  console.log(`Rejected (false positives)    : ${falsepos.length}  -> ${OUT_FALSEPOS}`);
  console.log('============================================================');
})();
