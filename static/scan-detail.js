(() => {
  const pageSize = 15;
  document.querySelectorAll('[data-scan-table]').forEach((container) => {
    const rows = Array.from(container.querySelectorAll('[data-table-row]'));
    const search = container.querySelector('[data-table-search]');
    const filter = container.querySelector('[data-table-filter]');
    const previous = container.querySelector('[data-table-prev]');
    const next = container.querySelector('[data-table-next]');
    const count = container.querySelector('[data-table-count]');
    const empty = container.querySelector('[data-table-empty]');
    if (!search || !previous || !next || !count || !empty) return;
    const isInventory = container.hasAttribute('data-inventory-table');
    const inventoryMode = isInventory ? container.getAttribute('data-inventory-mode') : null;
    const inventoryToolFilter = isInventory ? container.querySelector('[data-inventory-tool-filter]') : null;
    const toolButtons = isInventory ? Array.from(container.querySelectorAll('[data-inventory-tool]')) : [];
    const columns = isInventory ? Array.from(container.querySelectorAll('[data-inventory-column]')) : [];
    const hint = isInventory ? container.querySelector('[data-inventory-hint]') : null;
    const recordedLabel = isInventory ? container.querySelector('[data-inventory-recorded]') : null;
    let selectedTool = inventoryMode === 'tool' ? 'bandit' : 'all';
    let page = 0;
    const render = () => {
      const query = search.value.trim().toLocaleLowerCase('vi');
      const state = filter ? filter.value : 'all';
      const matches = rows.filter((row) => {
        const path = isInventory ? row.querySelector('.scan-path') : null;
        const content = path ? path.textContent : row.textContent;
        let matchesState;
        if (inventoryMode === 'tool') {
          const rowState = row.getAttribute(`data-inventory-${selectedTool}`);
          matchesState = state === 'all' ? ['recorded', 'error'].includes(rowState) : rowState === state;
        } else if (inventoryMode === 'unrecorded') {
          const tool = inventoryToolFilter ? inventoryToolFilter.value : 'all';
          const tools = tool === 'all' ? ['bandit', 'semgrep', 'osv-scanner'] : [tool];
          matchesState = tools.some((name) => {
            const rowState = row.getAttribute(`data-inventory-${name}`);
            return state === 'all' ? ['not_scanned', 'unknown'].includes(rowState) : rowState === state;
          });
        } else {
          matchesState = state === 'all' || row.dataset.tableState === state;
        }
        return matchesState && content.toLocaleLowerCase('vi').includes(query);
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
    if (inventoryToolFilter) inventoryToolFilter.addEventListener('change', () => { page = 0; render(); });
    previous.addEventListener('click', () => { page -= 1; render(); });
    next.addEventListener('click', () => { page += 1; render(); });
    const selectTool = (button) => {
      selectedTool = button.dataset.inventoryTool;
      toolButtons.forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
      columns.forEach((column) => { column.hidden = column.dataset.inventoryColumn !== selectedTool; });
      if (filter) filter.value = 'all';
      if (recordedLabel) recordedLabel.textContent = selectedTool === 'osv-scanner' ? 'Nguồn OSV báo có finding' : 'Tool ghi nhận file';
      if (hint) hint.textContent = selectedTool === 'osv-scanner'
        ? 'OSV chỉ ghi nhận nguồn có finding, không phải tất cả file đã quét; bảng cũng hiển thị lỗi nếu có.'
        : 'Bảng gồm file công cụ ghi nhận và file công cụ báo lỗi. Các file bị bỏ qua hoặc chưa xác định nằm ở phần bên dưới.';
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
})();
