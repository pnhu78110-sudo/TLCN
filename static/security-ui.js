document.addEventListener('change', event => {
  const select = event.target.closest('[data-project-switcher]');
  if (select && select.value) {
    if (window.SentriMotion) window.SentriMotion.navigate(select.value);
    else window.location.href = select.value;
  }
});

document.addEventListener('click', event => {
  const confirmation = event.target.closest('[data-confirm-click]');
  if (confirmation && !window.confirm(confirmation.dataset.confirmClick)) {
    event.preventDefault();
    return;
  }
  const toggle = event.target.closest('[data-finding-group-toggle]');
  if (toggle) {
    const group = document.getElementById(toggle.getAttribute('aria-controls'));
    if (group) {
      const expanded = toggle.getAttribute('aria-expanded') === 'true';
      group.hidden = expanded;
      toggle.setAttribute('aria-expanded', String(!expanded));
    }
    return;
  }
  const row = event.target.closest('[data-navigate]');
  if (row && !event.target.closest('a, button, input, select, textarea, details')) {
    window.location.href = row.dataset.navigate;
  }
});

document.addEventListener('submit', event => {
  const form = event.target;
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (form.hasAttribute('data-scan-submit')) {
    const button = form.querySelector('button');
    if (button) { button.disabled = true; button.textContent = 'Đang quét...'; }
  }
});
