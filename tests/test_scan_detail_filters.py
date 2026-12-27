import shutil
import subprocess
from pathlib import Path

import pytest


def test_active_request_filter_uses_three_evidence_groups():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js không có trong môi trường kiểm thử")
    script = r"""
const fs = require('fs');
const control = (value = '') => ({value, listeners: {}, addEventListener(event, fn) { this.listeners[event] = fn; }});
const search = control(), filter = control('all'), previous = control(), next = control(), count = {}, empty = {};
const rows = [
  {dataset: {tableState: 'current'}, textContent: '/both'},
  {dataset: {tableState: 'missing'}, textContent: '/other'},
  {dataset: {tableState: 'current'}, textContent: '/new'},
  {dataset: {tableState: 'missing'}, textContent: '/pending'},
  {dataset: {tableState: 'previous'}, textContent: '/earlier'},
];
const controls = {'[data-table-search]': search, '[data-table-filter]': filter,
  '[data-table-prev]': previous, '[data-table-next]': next, '[data-table-count]': count, '[data-table-empty]': empty};
const container = {querySelector: selector => controls[selector] || null,
  querySelectorAll: selector => selector === '[data-table-row]' ? rows : [], hasAttribute: () => false};
global.document = {querySelectorAll: () => [container]};
eval(fs.readFileSync(process.argv[1], 'utf8'));
const visible = () => rows.filter(row => !row.hidden).map(row => row.textContent).join(',');
for (const [group, expected] of Object.entries({
  all: '/both,/other,/new,/pending,/earlier', current: '/both,/new',
  previous: '/earlier', missing: '/other,/pending',
})) {
  filter.value = group;
  filter.listeners.change();
  if (visible() !== expected) throw Error(group + ': ' + visible());
}
"""
    js_path = Path(__file__).resolve().parents[1] / "static" / "scan-detail.js"
    subprocess.run([node, "-e", script, str(js_path)], check=True, capture_output=True, text=True)


def test_baseline_filters_combine_and_restore_rows():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js không có trong môi trường kiểm thử")
    script = r"""
const fs = require('fs');
const control = (value = '') => ({value, listeners: {}, addEventListener(event, fn) { this.listeners[event] = fn; }});
const search = control(), filter = control('all'), seed = control('all');
const previous = control(), next = control(), count = {}, empty = {};
const rows = [
  {dataset: {tableState: 'observed', tableSeed: 'eligible'}, textContent: '/products'},
  {dataset: {tableState: 'unknown', tableSeed: 'eligible'}, textContent: '/orders'},
  {dataset: {tableState: 'observed', tableSeed: 'other'}, textContent: '/static/app.js'},
  {dataset: {tableState: 'observed', tableSeed: 'deep_only'}, textContent: '/not-found'},
];
const controls = {'[data-table-search]': search, '[data-table-filter]': filter,
  '[data-table-seed-filter]': seed, '[data-table-prev]': previous, '[data-table-next]': next,
  '[data-table-count]': count, '[data-table-empty]': empty};
const container = {querySelector: (selector) => controls[selector] || null,
  querySelectorAll: (selector) => selector === '[data-table-row]' ? rows : [],
  hasAttribute: () => false};
global.document = {querySelectorAll: () => [container]};
eval(fs.readFileSync(process.argv[1], 'utf8'));
const visible = () => rows.filter(row => !row.hidden).map(row => row.textContent).join(',');
const check = (expected) => { if (visible() !== expected) throw Error(`${visible()} != ${expected}`); };
check('/products,/orders,/static/app.js,/not-found');
seed.value = 'eligible'; seed.listeners.change(); check('/products,/orders');
filter.value = 'observed'; filter.listeners.change(); check('/products');
seed.value = 'other'; seed.listeners.change(); check('/static/app.js');
seed.value = 'deep_only'; seed.listeners.change(); check('/not-found');
filter.value = 'all'; filter.listeners.change(); search.value = 'missing'; search.listeners.input(); check('');
search.value = ''; search.listeners.input(); seed.value = 'all'; seed.listeners.change();
check('/products,/orders,/static/app.js,/not-found');
"""
    js_path = Path(__file__).resolve().parents[1] / "static" / "scan-detail.js"
    subprocess.run([node, "-e", script, str(js_path)], check=True, capture_output=True, text=True)


def test_url_comparison_reuses_table_search_pagination_and_restores_default():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js không có trong môi trường kiểm thử')
    script = r"""
const fs = require('fs');
const control = (value = '') => ({value, listeners: {}, addEventListener(event, fn) { this.listeners[event] = fn; }});
const search = control(), filter = control('all'), seed = control('all'), previous = control(), next = control();
const count = {}, empty = {};
const rows = [
  {dataset: {tableState: 'observed', tableSeed: 'eligible', tableComparison: 'shared'}, textContent: '/normal HTTP 200 finding'},
  ...Array.from({length: 17}, (_, i) => ({dataset: {tableState: 'unknown', tableSeed: 'other', tableComparison: 'new'}, textContent: '/new' + i})),
  {dataset: {tableState: 'observed', tableSeed: 'eligible', tableComparison: 'new'}, textContent: '/new HTTP 200'},
];
const controls = {'[data-table-search]': search, '[data-table-filter]': filter,
  '[data-table-seed-filter]': seed, '[data-table-prev]': previous, '[data-table-next]': next,
  '[data-table-count]': count, '[data-table-empty]': empty};
const parent = {tagName: 'DETAILS', open: false, parentElement: null};
const container = {id: 'dast-url-comparison-table', parentElement: parent, tagName: 'DIV',
  querySelector: selector => controls[selector] || null, scrollIntoView() {},
  querySelectorAll: selector => selector === '[data-table-row]' ? rows : [], hasAttribute: () => false};
const button = group => ({dataset: {comparisonTarget: container.id, comparisonGroup: group},
  listeners: {}, addEventListener(e, f) {this.listeners[e] = f;}, setAttribute(k, v) {this[k] = v;}});
const added = button('new'), shared = button('shared'), reset = button('all'), buttons = [added, shared, reset];
global.document = {querySelectorAll: selector => selector === '[data-scan-table]' ? [container] : buttons,
  getElementById: () => container};
eval(fs.readFileSync(process.argv[1], 'utf8'));
const visible = () => rows.filter(row => !row.hidden);
if (visible().length !== 15) throw Error('default');
shared.listeners.click();
if (visible().length !== 1 || !visible()[0].textContent.includes('HTTP 200 finding')) throw Error('shared evidence');
added.listeners.click();
if (!parent.open || visible().length !== 15 || filter.disabled || seed.disabled) throw Error('comparison');
next.listeners.click();
if (visible().length !== 3) throw Error('pagination');
filter.value = 'unknown'; filter.listeners.change(); seed.value = 'other'; seed.listeners.change();
search.value = '/new16'; search.listeners.input();
if (visible().length !== 1 || visible()[0].textContent !== '/new16') throw Error('search');
reset.listeners.click();
if (visible().length !== 1 || visible()[0].textContent !== '/new16' || filter.value !== 'unknown' || seed.value !== 'other' || search.value !== '/new16') throw Error('reset filters');
search.value = ''; search.listeners.input(); filter.value = 'all'; filter.listeners.change();
seed.value = 'all'; seed.listeners.change();
if (visible().length !== 15) throw Error('restore');
"""
    js_path = Path(__file__).resolve().parents[1] / 'static' / 'scan-detail.js'
    subprocess.run([node, '-e', script, str(js_path)], check=True, capture_output=True, text=True)
