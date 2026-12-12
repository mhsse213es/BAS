import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setupDom, load } from './dom.mjs';

setupDom();
const { loadVariantMatrix } = await load(['loadVariantMatrix']);
const tick = () => new Promise((r) => setTimeout(r, 0));
const GRID = '☷'; // the &#9783; glyph; textContent does not decode entities

function button() {
  const card = document.createElement('div');
  const btn = document.createElement('button');
  card.appendChild(btn);
  document.body.appendChild(card);
  return btn;
}

test('variant matrix button shows its glyph, not the entity source, when opened and closed', async () => {
  globalThis.fetch = async () => ({ status: 200, json: async () => ({ rows: [] }) });
  const btn = button();
  loadVariantMatrix(btn, 'run-1', 'T1059.001');
  await tick();
  assert.equal(btn.textContent, `${GRID} Hide variant matrix`);
  loadVariantMatrix(btn, 'run-1', 'T1059.001');
  assert.equal(btn.textContent, `${GRID} View variant matrix`);
});

test('variant matrix button restores its glyph when the load fails', async () => {
  globalThis.fetch = async () => { throw new Error('offline'); };
  const btn = button();
  loadVariantMatrix(btn, 'run-2', 'T1105');
  await tick();
  assert.equal(btn.textContent, `${GRID} View variant matrix`);
});
