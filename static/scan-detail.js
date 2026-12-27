(() => {
  const pageSize = 15;
  const comparisonTables = new Map();
  document.querySelectorAll('[data-scan-table]').forEach((container) => {
    const rows = Array.from(container.querySelectorAll('[data-table-row]'));
    const search = container.querySelector('[data-table-search]');
    const filter = container.querySelector('[data-table-filter]');
    const originFilter = container.querySelector('[data-table-origin-filter]');
    const methodFilter = container.querySelector('[data-table-method-filter]');
    const seedFilter = container.querySelector('[data-table-seed-filter]');
    const previous = container.querySelector('[data-table-prev]');
    const next = container.querySelector('[data-table-next]');
    const count = container.querySelector('[data-table-count]');
    const empty = container.querySelector('[data-table-empty]');
    if (!search || !previous || !next || !count || !empty) return;
    const isInventory = container.hasAttribute('data-inventory-table');
    const inventoryMode = isInventory ? container.getAttribute('data-inventory-mode') : null;
    const toolButtons = isInventory ? Array.from(container.querySelectorAll('[data-inventory-tool]')) : [];
    const columns = isInventory ? Array.from(container.querySelectorAll('[data-inventory-column]')) : [];
    const hint = isInventory ? container.querySelector('[data-inventory-hint]') : null;
    const recordedLabel = isInventory ? container.querySelector('[data-inventory-recorded]') : null;
    let selectedTool = inventoryMode === 'tool' ? 'bandit' : 'all';
    let comparisonGroup = 'all';
    let page = 0;
    const render = () => {
      const query = search.value.trim().toLocaleLowerCase('vi');
      const state = filter ? filter.value : 'all';
      const seedState = seedFilter ? seedFilter.value : 'all';
      const matches = rows.filter((row) => {
        if (originFilter && originFilter.value !== 'all' && row.dataset.tableOrigin !== originFilter.value) return false;
        if (methodFilter && methodFilter.value !== 'all' &&
            !(row.dataset.tableMethods || '').split(' ').includes(methodFilter.value)) return false;
        if (comparisonGroup !== 'all' && row.dataset.tableComparison !== comparisonGroup) return false;
        const path = isInventory ? row.querySelector('.scan-path') : null;
        const content = path ? path.textContent : row.textContent;
        let matchesState;
        if (inventoryMode === 'tool') {
          const rowState = row.getAttribute(`data-inventory-${selectedTool}`);
          matchesState = state === 'all' ? ['recorded', 'error'].includes(rowState) : rowState === state;
        } else {
          matchesState = state === 'all' || row.dataset.tableState === state;
        }
        return matchesState && (seedState === 'all' || row.dataset.tableSeed === seedState)
          && content.toLocaleLowerCase('vi').includes(query);
      });
      page = Math.min(page, Math.max(0, Math.ceil(matches.length / pageSize) - 1));
      const first = page * pageSize;
      const visible = new Set(matches.slice(first, first + pageSize));
      rows.forEach((row) => { row.hidden = !visible.has(row); });
      count.textContent = matches.length ? `Hiển thị ${first + 1}–${Math.min(first + pageSize, matches.length)} / ${matches.length}` : '0 kết quả';
      empty.hidden = matches.length !== 0;
      previous.disabled = page === 0;
      next.disabled = first + pageSize >= matches.length;
    };
    search.addEventListener('input', () => { page = 0; render(); });
    if (filter) filter.addEventListener('change', () => { page = 0; render(); });
    if (originFilter) originFilter.addEventListener('change', () => { page = 0; render(); });
    if (methodFilter) methodFilter.addEventListener('change', () => { page = 0; render(); });
    if (seedFilter) seedFilter.addEventListener('change', () => { page = 0; render(); });
    if (container.id) comparisonTables.set(container.id, (group) => {
      comparisonGroup = group;
      page = 0;
      render();
    });
    previous.addEventListener('click', () => { page -= 1; render(); });
    next.addEventListener('click', () => { page += 1; render(); });
    const selectTool = (button) => {
      selectedTool = button.dataset.inventoryTool;
      toolButtons.forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
      columns.forEach((column) => { column.hidden = column.dataset.inventoryColumn !== selectedTool; });
      if (filter) filter.value = 'all';
      if (recordedLabel) recordedLabel.textContent = selectedTool === 'osv-scanner' ? 'Nguồn OSV báo có phát hiện' : 'Tệp được công cụ ghi nhận';
      if (hint) {
        hint.hidden = selectedTool !== 'osv-scanner';
        hint.textContent = 'OSV ghi nhận nguồn có phát hiện và lỗi đọc.';
      }
      page = 0;
      render();
    };
    toolButtons.forEach((button) => {
      button.disabled = false;
      button.addEventListener('click', () => selectTool(button));
    });
    if (inventoryMode === 'tool' && toolButtons.length) selectTool(toolButtons[0]);
    container.querySelectorAll('[data-table-controls]').forEach((control) => { control.hidden = false; });
    render();
  });
  document.querySelectorAll('[data-comparison-target]').forEach((button) => {
    const select = comparisonTables.get(button.dataset?.comparisonTarget);
    if (!select) { button.disabled = true; return; }
    button.addEventListener('click', () => {
      select(button.dataset.comparisonGroup);
      document.querySelectorAll('[data-comparison-target]').forEach((item) => {
        if (item.dataset.comparisonTarget === button.dataset.comparisonTarget)
          item.setAttribute('aria-pressed', String(item === button));
      });
      const target = document.getElementById(button.dataset.comparisonTarget);
      for (let node = target; node; node = node.parentElement)
        if (node.tagName === 'DETAILS') node.open = true;
      target.scrollIntoView({behavior: 'smooth', block: 'start'});
    });
  });
})();

(() => {
  document.querySelectorAll('[data-scan-tabs]').forEach((section) => {
    if (!section.matches?.('[data-scan-tabs]')) return;
    const tablist = section.querySelector('[role="tablist"]');
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const select = (selected) => {
      tabs.forEach((tab) => {
        const active = tab === selected;
        tab.setAttribute('aria-selected', String(active));
        tab.tabIndex = active ? 0 : -1;
        document.getElementById(tab.getAttribute('aria-controls')).hidden = !active;
      });
    };
    tabs.forEach((tab, index) => {
      if (tab.tagName !== 'A') tab.addEventListener('click', () => select(tab));
      tab.addEventListener('keydown', (event) => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        else return;
        event.preventDefault();
        if (tabs[next].tagName !== 'A') select(tabs[next]);
        if (tabs[next].tagName === 'A') tabs[next].tabIndex = 0;
        tabs[next].focus();
      });
    });
    const preferred = section.dataset?.defaultScanPanel;
    select(tabs.find((tab) => tab.getAttribute('aria-controls') === preferred) || tabs[0]);
    tablist.hidden = false;
  });
})();
