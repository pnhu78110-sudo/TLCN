(() => {
  document.querySelectorAll('.ai-review').forEach(panel => {
    const form = panel.querySelector('form');
    const regenerate = panel.querySelector('[data-review-version]');
    if ('#' + panel.id === location.hash) {
      panel.open = true;
      const outer = panel.parentElement.closest('details');
      if (outer) outer.open = true;
    }
    form.addEventListener('input', () => {
      form.querySelector('button').disabled = !form.querySelector('input[type=radio]:checked');
      form.querySelector('[role=alert]').hidden = form.elements.safety.value !== '0';
      if (regenerate) regenerate.hidden = true;
    });
  });
  const dialog = document.getElementById('ai-preview-dialog');
  if (!dialog) return;
  const fields = document.getElementById('ai-preview-fields');
  const note = document.getElementById('ai-preview-note');
  const error = document.getElementById('ai-preview-error');
  const next = document.getElementById('ai-preview-next');
  const back = document.getElementById('ai-preview-back');
  const cancel = document.getElementById('ai-preview-cancel');
  let resolvePreview = null, draft = null, approved = null, editors = {};

  const request = async payload => {
    const response = await fetch(dialog.dataset.url, {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': dialog.dataset.csrf},
      body: JSON.stringify(payload)
    });
    let data;
    try { data = await response.json(); } catch (_) { throw new Error('Không thể chuẩn bị bản xem trước.'); }
    if (!response.ok) throw new Error(data.error || 'Không thể chuẩn bị bản xem trước.');
    return data;
  };
  const showError = message => { error.textContent = message; error.style.display = 'block'; };
  const field = (label, value, readonly) => {
    const wrapper = document.createElement('label');
    const title = document.createElement('strong'); title.textContent = label;
    const input = document.createElement('textarea');
    input.value = value; input.readOnly = readonly; input.rows = readonly ? 4 : 7;
    input.style.cssText = 'display:block;width:100%;margin-top:5px;resize:vertical;font:13px monospace';
    wrapper.append(title, input); fields.appendChild(wrapper); return input;
  };
  const renderDraft = () => {
    fields.replaceChildren(); editors = {}; approved = null; error.style.display = 'none';
    back.hidden = true; next.textContent = 'Xem trước nội dung gửi';
    note.textContent = draft.policy === 'minimal'
      ? 'Chế độ tối thiểu chỉ gửi thông tin được phép.'
      : 'Bạn có thể xóa hoặc thay phần cần ẩn bằng [REDACTED].';
    if (draft.kind === 'finding') {
      if (draft.review) field('Đánh giá gửi kèm', draft.review, true);
      draft.sources.forEach(source => {
        editors[source.id] = field(`[${source.id}] ${source.label}${source.id === 'E1' || source.required ? ' · bắt buộc' : ''}`,
                                   source.content, source.id === 'E1');
      });
    } else {
      field('Dữ liệu bắt buộc', draft.required, true);
      editors.question = field(draft.policy === 'minimal' ? 'Câu hỏi · chủ đề chung' : 'Câu hỏi · bắt buộc', draft.question, draft.policy === 'minimal');
      editors.question.rows = 3;
      editors.content = field(draft.policy === 'minimal' ? 'Dữ liệu gửi' : 'Dữ liệu có thể chỉnh sửa', draft.content, draft.policy === 'minimal');
    }
  };
  const finish = result => {
    if (!result && draft?.token) {
      fetch(dialog.dataset.url, {method:'POST', keepalive:true,
        headers:{'Content-Type':'application/json', 'X-CSRF-Token':dialog.dataset.csrf},
        body:JSON.stringify({cancel_token:draft.token})}).catch(() => {});
    }
    const resolve = resolvePreview; resolvePreview = null; dialog.close();
    if (resolve) resolve(result);
  };
  cancel.addEventListener('click', () => finish(null));
  dialog.addEventListener('cancel', event => { event.preventDefault(); finish(null); });
  back.addEventListener('click', () => {
    if (draft.kind === 'finding') draft.sources.forEach(source => { source.content = editors[source.id]?.value ?? source.content; });
    else { draft.question = editors.question.value; draft.content = editors.content.value; }
    renderDraft();
  });
  next.addEventListener('click', async () => {
    if (approved) { finish({token: approved.token, question: approved.question}); return; }
    next.disabled = true; error.style.display = 'none';
    try {
      const payload = {review_token: draft.token};
      if (draft.kind === 'finding') {
        payload.sources = Object.fromEntries(Object.entries(editors).filter(([id]) => id !== 'E1').map(([id, input]) => [id, input.value]));
      } else { payload.content = editors.content.value; payload.question = editors.question.value; }
      approved = await request(payload);
      fields.style.display = 'none';
      const review = document.createElement('textarea');
      review.id = 'ai-preview-final'; review.readOnly = true; review.value = approved.prompt; review.rows = 18;
      review.style.cssText = 'width:100%;resize:vertical;font:13px monospace';
      fields.parentElement.insertBefore(review, fields.nextSibling);
      note.textContent = 'Nội dung dưới đây sẽ được gửi đến Gemini sau khi bạn xác nhận.';
      next.textContent = 'Xác nhận gửi Gemini'; back.hidden = false;
    } catch (err) { showError(err.message); }
    finally { next.disabled = false; }
  });
  back.addEventListener('click', () => {
    document.getElementById('ai-preview-final')?.remove(); fields.style.display = '';
  });
  window.SentriAIPreview = {
    open: async options => {
      try {
        draft = await request(options);
        if (draft.kind === 'local') return {kind: 'local'};
        document.getElementById('ai-preview-final')?.remove(); fields.style.display = '';
        renderDraft(); dialog.showModal();
        return await new Promise(resolve => { resolvePreview = resolve; });
      } catch (err) { window.alert(err.message); return null; }
    }
  };
  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!form.dataset.aiAction) return;
    event.preventDefault();
    const options = {action: form.dataset.aiAction, finding_id: form.dataset.findingId};
    if (form.dataset.reviewVersion) options.review_version = Number(form.dataset.reviewVersion);
    const question = form.querySelector('[name=question]');
    if (question) options.question = question.value.trim();
    const button = form.querySelector('button[type=submit], button:not([type])');
    if (button) button.disabled = true;
    try {
      const result = await window.SentriAIPreview.open(options);
      if (!result || !result.token) return;
      if (question && result.question != null) question.value = result.question;
      const input = document.createElement('input'); input.type = 'hidden'; input.name = 'ai_preview_token'; input.value = result.token;
      form.appendChild(input); form.submit();
    } finally { if (button) button.disabled = false; }
  });
})();
