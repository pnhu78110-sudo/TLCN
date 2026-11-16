(() => {
  const password = document.querySelector('[data-password-policy]');
  const confirmation = document.querySelector('[data-password-confirmation]');
  const feedback = document.querySelector('[data-password-feedback]');
  if (!password || !feedback) return;

  const checks = (value) => ({
    length: value.length >= 12 && value.length <= 256,
    lower: /[a-z]/.test(value),
    upper: /[A-Z]/.test(value),
    digit: /\d/.test(value),
    special: /[^A-Za-z0-9\s]/.test(value),
  });

  const render = () => {
    const value = password.value;
    const result = checks(value);
    const complete = Object.values(result).every(Boolean);
    feedback.querySelectorAll('[data-password-rule]').forEach((item) => {
      const valid = result[item.dataset.passwordRule];
      item.classList.toggle('is-valid', Boolean(valid));
      item.classList.toggle('is-invalid', Boolean(value) && !valid);
    });
    feedback.setAttribute('aria-label', complete ? 'Mật khẩu đáp ứng yêu cầu.' : 'Mật khẩu chưa đáp ứng đủ yêu cầu.');
    password.setCustomValidity(!value || complete ? '' : 'Mật khẩu chưa đáp ứng đủ yêu cầu.');
    if (confirmation) {
      const matches = !confirmation.value || confirmation.value === value;
      confirmation.setCustomValidity(matches ? '' : 'Xác nhận mật khẩu chưa khớp.');
    }
  };

  password.addEventListener('input', render);
  confirmation?.addEventListener('input', render);
  password.form?.addEventListener('submit', render);
  render();
})();
