// Page-side capture for the G1e harness. Computed styles are keyed by a
// structural path (tag + child index from body); G1e changes attributes only,
// so paths match one-to-one between the builds.
import { SEP } from './compare.mjs';

export async function settle(page) {
  await page.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {});
  await page.evaluate(async () => {
    await document.fonts.ready;
    // Loaders render after their fetch resolves, sometimes through further
    // promises or short timers that network idle does not cover: wait until
    // the DOM has been quiet for 300 ms (at most 5 s).
    await new Promise((resolve) => {
      let timer = setTimeout(done, 300);
      const cap = setTimeout(done, 5000);
      const mo = new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(done, 300); });
      mo.observe(document.documentElement, { subtree: true, childList: true, attributes: true, characterData: true });
      function done() { mo.disconnect(); clearTimeout(timer); clearTimeout(cap); resolve(); }
    });
    for (const a of document.getAnimations()) {
      const t = a.effect && a.effect.getComputedTiming();
      if (t && t.iterations === Infinity) { a.pause(); a.currentTime = 0; } else { a.finish(); }
    }
  });
}

export async function snapshotStyles(page, props) {
  return page.evaluate(({ props, sep }) => {
    // Freeze animations again at the moment of reading, the same way settle() does: a page that re-renders on a
    // timer (the dashboard's live dot) starts fresh animations after settle(), and reading one mid-cycle makes the
    // same build differ from itself (opacity 0.945 vs 1).
    for (const a of document.getAnimations()) {
      const t = a.effect && a.effect.getComputedTiming();
      if (t && t.iterations === Infinity) { a.pause(); a.currentTime = 0; } else { a.finish(); }
    }
    // Expand shorthands to the longhands the browser actually computes.
    const longhands = new Set();
    for (const p of props) {
      const s = document.createElement('div').style;
      s.setProperty(p, 'initial');
      if (s.length) for (let i = 0; i < s.length; i++) longhands.add(s[i]); else longhands.add(p);
    }
    const list = [...longhands].sort();
    const out = { '#props': list.join(sep) };
    (function walk(el, path) {
      const cs = getComputedStyle(el);
      out[path] = list.map((p) => cs.getPropertyValue(p)).join(sep);
      let i = 0;
      for (const c of el.children) walk(c, `${path}>${c.tagName.toLowerCase()}:${i++}`);
    })(document.body, 'body');
    return out;
  }, { props, sep: SEP });
}

export async function elementPath(page, selector) {
  return page.evaluate((sel) => {
    let el = document.querySelector(sel);
    const parts = [];
    while (el && el !== document.body) {
      parts.unshift(`${el.tagName.toLowerCase()}:${[...el.parentElement.children].indexOf(el)}`);
      el = el.parentElement;
    }
    return ['body', ...parts].join('>');
  }, selector);
}

export async function screenshot(page, masks = []) {
  // Cancel animations outright: pausing a blink at time 0 still left its edge pixels one colour step apart between
  // two identical builds, and a cancelled animation renders its plain style.
  await page.evaluate(() => {
    for (const a of document.getAnimations()) a.cancel();
    // Two things that come and go with timing, not with how the page renders: the toast (clears itself after 3.8s) and
    // the sidebar count badges (repainted by a 5s poll and by page loads). A mask cannot cover an element that exists in
    // only one of the two builds, so they are hidden in both.
    const toast = document.getElementById('toast');
    if (toast) toast.className = '';
    // The dashboard's blinking live dot is the same kind of thing: its edge and glow pixels vary with the blink phase.
    for (const b of document.querySelectorAll('.nav-badge, .dot-live')) b.style.visibility = 'hidden';
  });
  return page.screenshot({ fullPage: true, animations: 'disabled', caret: 'hide', mask: masks.map((m) => page.locator(m)) });
}

const STEP_MS = 30_000;

export async function runSteps(page, steps) {
  for (const s of steps) {
    // A per-step limit: a selector that matches only a hidden element otherwise waits out the whole 30-minute test.
    if (s.click) await page.click(s.click, { timeout: STEP_MS });
    else if (s.fill) await page.fill(s.fill[0], s.fill[1], { timeout: STEP_MS });
    else if (s.select) await page.selectOption(s.select[0], s.select[1], { timeout: STEP_MS });
    else throw new Error(`unknown checkpoint step ${JSON.stringify(s)}`);
    await settle(page);
  }
}
