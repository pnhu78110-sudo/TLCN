"""Exercise the local table controls without needing a browser or network."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_scan_detail_search_filter_pagination_and_empty_state():
    script_path = Path(__file__).resolve().parents[1] / "static" / "scan-detail.js"
    harness = r"""
const fs = require('fs');
const assert = require('assert');
function control(value = '') {
  return {value, hidden: false, disabled: false, textContent: '', listeners: {},
          addEventListener(name, callback) { this.listeners[name] = callback; },
          trigger(name) { this.listeners[name](); }};
}
const search = control(), filter = control('all'), prev = control(), next = control();
const count = control(), empty = control(), controls = [{hidden:true}, {hidden:true}];
const rows = Array.from({length: 33}, (_, i) => ({hidden:false, textContent:`GET /orders/${i}`,
  dataset:{tableState:i < 18 ? 'missing' : 'seen'}}));
const items = {'[data-table-search]':search, '[data-table-filter]':filter, '[data-table-prev]':prev,
  '[data-table-next]':next, '[data-table-count]':count, '[data-table-empty]':empty};
const container = {hasAttribute: () => false, querySelector: selector => items[selector],
  querySelectorAll: selector => selector === '[data-table-row]' ? rows : controls};
global.document = {querySelectorAll: () => [container]};
eval(fs.readFileSync(process.argv[1], 'utf8'));
assert.strictEqual(rows.filter(row => !row.hidden).length, 15);
assert.strictEqual(count.textContent, 'Hiển thị 1–15 / 33');
assert.strictEqual(prev.disabled, true);
assert.ok(controls.every(item => !item.hidden));
next.trigger('click');
assert.strictEqual(count.textContent, 'Hiển thị 16–30 / 33');
filter.value = 'missing'; filter.trigger('change');
assert.strictEqual(count.textContent, 'Hiển thị 1–15 / 18');
next.trigger('click');
assert.strictEqual(count.textContent, 'Hiển thị 16–18 / 18');
assert.strictEqual(next.disabled, true);
search.value = 'orders/3'; search.trigger('input');
assert.strictEqual(count.textContent, 'Hiển thị 1–1 / 1');
assert.strictEqual(rows[3].hidden, false);
search.value = 'not-present'; search.trigger('input');
assert.strictEqual(count.textContent, '0 kết quả');
assert.strictEqual(empty.hidden, false);
assert.ok(rows.every(row => row.hidden));
"""
    subprocess.run([shutil.which("node"), "-e", harness, str(script_path)], check=True, timeout=10)


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_inventory_shows_recorded_and_errors_per_tool_and_other_statuses_separately():
    script_path = Path(__file__).resolve().parents[1] / "static" / "scan-detail.js"
    harness = r"""
const fs = require('fs');
const assert = require('assert');
function control(value = '') {
  return {value, hidden:false, disabled:false, textContent:'', listeners:{}, dataset:{}, attributes:{},
          addEventListener(name, callback) { this.listeners[name] = callback; },
          setAttribute(name, value) { this.attributes[name] = value; },
          trigger(name) { this.listeners[name](); }};
}
const tools = ['bandit', 'semgrep', 'osv-scanner'].map(name => {
  const button = control(); button.dataset.inventoryTool = name; button.disabled = true; return button;
});
const makeRows = () => Array.from({length: 33}, (_, i) => ({hidden:false, dataset:{}, textContent:`file${i}.py`,
  querySelector: () => ({textContent:`file${i}.py`}),
  getAttribute(name) {
    if (name === 'data-inventory-bandit') return i < 17 ? 'recorded' : i < 22 ? 'not_scanned' : i < 27 ? 'error' : 'unknown';
    if (name === 'data-inventory-semgrep') return i < 20 ? 'recorded' : 'unknown';
    if (name === 'data-inventory-osv-scanner') return i < 3 ? 'recorded' : 'unknown';
    return null;
  }}));
function table(mode) {
  const search = control(), filter = control('all'), prev = control(), next = control();
  const count = control(), empty = control(), hint = control(), label = control(), toolFilter = control('all');
  const rows = makeRows().filter((row, i) => mode === 'tool' || i >= 3);
  const columns = ['bandit', 'semgrep', 'osv-scanner'].map(name => ({hidden:false, dataset:{inventoryColumn:name}}));
  const items = {'[data-table-search]':search, '[data-table-filter]':filter, '[data-table-prev]':prev,
    '[data-table-next]':next, '[data-table-count]':count, '[data-table-empty]':empty,
    '[data-inventory-hint]':hint, '[data-inventory-recorded]':label,
    '[data-inventory-tool-filter]': mode === 'unrecorded' ? toolFilter : null};
  const controls = [{hidden:true}, {hidden:true}];
  const container = {hasAttribute: name => name === 'data-inventory-table',
    getAttribute: name => name === 'data-inventory-mode' ? mode : null,
    querySelector: selector => items[selector],
    querySelectorAll(selector) { return selector === '[data-table-row]' ? rows : selector === '[data-inventory-tool]' ? (mode === 'tool' ? tools : [])
      : selector === '[data-inventory-column]' ? columns : controls; }};
  return {container, search, filter, prev, next, count, empty, hint, label, rows, columns, toolFilter};
}
const primary = table('tool'), separate = table('unrecorded');
global.document = {querySelectorAll: () => [primary.container, separate.container]};
eval(fs.readFileSync(process.argv[1], 'utf8'));
assert.ok(tools.every(tool => !tool.disabled));
assert.strictEqual(primary.count.textContent, 'Hiển thị 1–15 / 22');
assert.deepStrictEqual(primary.columns.map(col => col.hidden), [false, true, true]);
assert.strictEqual(tools[0].attributes['aria-pressed'], 'true');
primary.next.trigger('click');
assert.strictEqual(primary.count.textContent, 'Hiển thị 16–22 / 22');
assert.ok(primary.rows.slice(22, 27).every(row => !row.hidden)); // Bandit errors stay with Bandit.
assert.ok(primary.rows.slice(17, 22).every(row => row.hidden)); // Skipped is not in the tool table.
primary.filter.value = 'error'; primary.filter.trigger('change');
assert.strictEqual(primary.count.textContent, 'Hiển thị 1–5 / 5');
tools[1].trigger('click'); // Reset to recorded + errors for Semgrep.
assert.strictEqual(primary.filter.value, 'all');
assert.strictEqual(primary.count.textContent, 'Hiển thị 1–15 / 20');
tools[2].trigger('click');
assert.strictEqual(primary.count.textContent, 'Hiển thị 1–3 / 3');
assert.strictEqual(primary.label.textContent, 'Nguồn OSV báo có finding');
assert.deepStrictEqual(primary.columns.map(col => col.hidden), [true, true, false]);
assert.strictEqual(separate.count.textContent, 'Hiển thị 1–15 / 30');
separate.toolFilter.value = 'bandit'; separate.toolFilter.trigger('change');
separate.filter.value = 'not_scanned'; separate.filter.trigger('change');
assert.strictEqual(separate.count.textContent, 'Hiển thị 1–5 / 5');
separate.filter.value = 'unknown'; separate.filter.trigger('change');
assert.strictEqual(separate.count.textContent, 'Hiển thị 1–6 / 6');
separate.toolFilter.value = 'semgrep'; separate.toolFilter.trigger('change');
assert.strictEqual(separate.count.textContent, 'Hiển thị 1–13 / 13');
separate.search.value = 'file30.py'; separate.search.trigger('input');
assert.strictEqual(separate.count.textContent, 'Hiển thị 1–1 / 1');
separate.search.value = 'no-such-file'; separate.search.trigger('input');
assert.strictEqual(separate.count.textContent, '0 kết quả');
assert.strictEqual(separate.empty.hidden, false);
"""
    subprocess.run([shutil.which("node"), "-e", harness, str(script_path)], check=True, timeout=10)
