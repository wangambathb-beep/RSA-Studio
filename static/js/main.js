/* RSA Studio browser interactions. All RSA arithmetic and traces come from Flask. */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { keys: null, candidates: [], user: null, csrfToken: '', selected: { type: 'owner' }, format: 'decimal', inputFormat: 'decimal', executions: {}, messagePackage: null };
let toastTimer;
let executionSequence = 0;

async function api(url, options = {}) {
  let response;
  const requestController = new AbortController();
  const timeout = setTimeout(() => requestController.abort(), 12000);
  try {
    response = await fetch(url, { ...options, signal: options.signal || requestController.signal,
      headers: { 'Content-Type': 'application/json', ...(state.csrfToken ? { 'X-CSRF-Token': state.csrfToken } : {}), ...(options.headers || {}) } });
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('The RSA Studio server did not respond in time. Please retry.');
    throw new Error(`Cannot reach the RSA Studio server at ${location.origin}. Start or reconnect the Flask server, then retry.`);
  } finally {
    clearTimeout(timeout);
  }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}
const post = (url, data = {}) => api(url, { method: 'POST', body: JSON.stringify(data) });
function revealAuthenticatedApp(payload) {
  state.user = payload.user;
  state.csrfToken = payload.csrf_token;
  document.body.classList.remove('auth-required');
  $('#current-account').textContent = payload.user.username;
  $('#account-controls').classList.remove('hidden');
}
function clearWorkspaceForAccountSwitch() {
  for (const mode of ['encrypt', 'decrypt']) clearTimeout(state.executions[mode]?.timer);
  state.executions = {}; state.messagePackage = null; state.keys = null; state.candidates = [];
  state.selectedCandidateIds = []; state.activeCandidateId = null; state.selected = { type: 'owner' };
  $('#plaintext').value = ''; $('#ciphertext').value = ''; $('#decrypt-password').value = '';
  $('#encrypt-output').textContent = 'Your ciphertext will appear here.';
  $('#decrypt-output').textContent = 'Your recovered message will appear here.';
  $('#encrypt-rows').innerHTML = '<p class="empty-state">Enter a message and choose a recipient to begin.</p>';
  $('#decrypt-rows').innerHTML = '<p class="empty-state">Paste ciphertext generated for your key to begin.</p>';
  $('#technical-encrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
  $('#technical-decrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
  $('#encoding-values').textContent = 'Your character codes will appear here.'; $('#cipher-progress').textContent = '[]';
  $('#decrypt-encoding-values').textContent = 'Values appear as execution reaches each character.'; $('#plain-progress').textContent = '""';
  $('#sharing-actions').classList.add('hidden'); $('#message-information').classList.add('hidden');
  $('#decrypt-package-information').classList.add('hidden');
  $('#message-information').textContent = ''; $('#decrypt-package-information').textContent = '';
  $('#encrypt-params').textContent = ''; $('#decrypt-params').textContent = '';
  $('#plain-count').textContent = '0'; $('#cipher-count').textContent = '0';
  $('#friend-search').value = ''; $('#saved-keys').innerHTML = '<p class="empty-state">Sign in to view saved keys.</p>';
  $('#temporary-candidates').innerHTML = '<p class="empty-state">No temporary candidates.</p>';
  $('#archive-counter').textContent = '0 / 10 key pairs';
  $('#key-cards').innerHTML = '<div class="empty-key">Select a key after signing in.</div>';
  $('#key-log').innerHTML = '<p class="log-comment">// Key details are available after signing in.</p>';
  $('#information-tab').innerHTML = ''; $('#selected-title').textContent = 'Selected Key Set';
  $('#key-success').classList.add('hidden');
  $('#key-log-password').value = ''; $('#confirm-keys-password').value = '';
  $('#password-current').value = ''; $('#password-new').value = ''; $('#password-confirm').value = '';
  for (const mode of ['encrypt', 'decrypt']) {
    const workspace = $(`#view-${mode}`);
    $('.status', workspace).textContent = 'Ready'; $('.position', workspace).textContent = 'Character 0 of 0';
    $('.percent', workspace).textContent = '0%'; $('.progress-fill', workspace).style.width = '0%';
    setExecutionControls(mode, false, true, false);
    $(`#run-${mode}`).disabled = false;
    $(`#work-log-${mode}`).innerHTML = '<p class="empty-state">No completed operations yet.</p>';
  }
}
function showLogin(error = '') {
  document.body.classList.add('auth-required');
  $('#login-form button[type="submit"]').disabled = false;
  $('#register-form button[type="submit"]').disabled = false;
  state.selectedCandidateIds = [];
  state.activeCandidateId = null;
  $('#auth-error').textContent = error;
}
async function ensureCsrfToken() {
  if (state.csrfToken) return;
  const payload = await api('/auth/state');
  state.csrfToken = payload.csrf_token;
}
async function runAuthSubmit(form, operation, pendingText) {
  if (form.dataset.pending === 'true') return;
  const button = $('button[type="submit"]', form);
  const originalText = button.textContent;
  const switchButton = $('#auth-switch');
  form.dataset.pending = 'true'; button.disabled = true; button.textContent = pendingText;
  switchButton.disabled = true; button.setAttribute('aria-busy', 'true'); $('#auth-error').textContent = pendingText;
  try { await ensureCsrfToken(); await operation(); }
  catch (error) { $('#auth-error').textContent = error.message; }
  finally {
    form.dataset.pending = 'false'; button.disabled = false; button.textContent = originalText;
    switchButton.disabled = false; button.removeAttribute('aria-busy');
  }
}
async function handleIncomingLink() {
  if (!location.hash.startsWith('#message=')) return;
  try {
    const raw = base64UrlDecode(location.hash.slice('#message='.length));
    const message = parseMessagePackage(raw);
    await verifyMessageChecksum(message);
    $('#ciphertext').value = JSON.stringify(message, null, 2);
    $('#cipher-count').textContent = message.ciphertext.length;
    $('#decrypt-package-information').innerHTML = `<strong>Encrypted message detected</strong><br>Recipient Key ID: ${escapeHtml(message.key_id)}<br>Algorithm: ${escapeHtml(message.algorithm)} · Format: ${escapeHtml(message.version)}<br>Checksum valid · sender is not authenticated by this educational format.`;
    $('#decrypt-package-information').classList.remove('hidden');
    showView('decrypt');
    history.replaceState(null, '', `${location.pathname}${location.search}`);
  } catch (error) {
    $('#decrypt-package-information').textContent = error.message;
    $('#decrypt-package-information').classList.remove('hidden');
    showView('decrypt');
    history.replaceState(null, '', `${location.pathname}${location.search}`);
  }
}
async function finishSignIn(payload) {
  clearWorkspaceForAccountSwitch();
  revealAuthenticatedApp(payload);
  state.selectedCandidateIds = [];
  state.activeCandidateId = null;
  try {
    await refreshKeys();
  } catch (error) {
    $('#saved-keys').innerHTML = '<p class="empty-state">Account is signed in, but key data could not be loaded. Retry by reloading.</p>';
    toast(`Signed in, but account key data could not be loaded: ${error.message}`);
  }
  try {
    await refreshWorkLogs();
  } catch (error) {
    for (const mode of ['encrypt', 'decrypt']) {
      $(`#work-log-${mode}`).innerHTML = `<p class="empty-state">Work log unavailable: ${escapeHtml(error.message)}</p>`;
    }
    toast(`Signed in, but work history could not be loaded: ${error.message}`);
  }
  if (payload.legacy_migration?.available) {
    const detail = payload.legacy_migration;
    $('#legacy-import-summary').textContent = `Found ${detail.owner_key ? 'the existing local RSA key pair' : 'no local owner key'} and ${detail.public_keys} saved public key(s). You can import them once into this account or start fresh.`;
    $('#legacy-import-dialog').showModal();
    return;
  }
  await handleIncomingLink();
}
async function refreshWorkLogs() {
  for (const mode of ['encrypt', 'decrypt']) {
    const { entries } = await api(`/work-log?mode=${mode}`);
    const container = $(`#work-log-${mode}`);
    container.innerHTML = entries.length ? entries.map(entry => `<details class="work-entry"><summary><span>${entry.mode === 'encrypt' ? 'Encryption' : 'Decryption'} · ${escapeHtml(entry.label)}</span><time>${escapeHtml(new Date(entry.created_at).toLocaleString())}</time></summary><div class="work-entry-details"><p><strong>Input</strong></p><pre>${escapeHtml(entry.input_text)}</pre><p><strong>Output</strong></p><pre>${escapeHtml(entry.output_text)}</pre>${entry.recipient_key_id ? `<small>Recipient Key ID: ${escapeHtml(entry.recipient_key_id)}</small>` : ''}</div></details>`).join('') : '<p class="empty-state">No completed operations yet.</p>';
  }
}
async function bootstrapAuth() {
  $('#auth-error').textContent = 'Connecting to RSA Studio…';
  try {
    const payload = await api('/auth/state');
    state.csrfToken = payload.csrf_token;
    $('#login-form button[type="submit"]').disabled = false;
    $('#register-form button[type="submit"]').disabled = false;
    if (!payload.user) { showLogin(); return; }
    await finishSignIn(payload);
  } catch (error) {
    showLogin(error.message);
    $('#auth-error').textContent = `${error.message} Authentication will remain available to retry.`;
  }
}
function toast(message) {
  const node = $('#toast'); node.textContent = message; node.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => node.classList.remove('show'), 3200);
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
}
function showView(view) {
  $$('.view').forEach(el => el.classList.add('hidden'));
  $(`#view-${view}`).classList.remove('hidden');
  $$('.nav-button').forEach(button => button.classList.toggle('active', button.dataset.view === view));
  history.replaceState(null, '', `#${view}`);
}

async function refreshKeys() {
  state.keys = await api('/keys');
  const candidatePayload = await api('/keys/candidates');
  state.candidates = candidatePayload.candidates;
  $('#archive-counter').textContent = `${state.keys.archive.count} / ${state.keys.archive.limit} key pairs · Active: ${state.keys.keys.filter(key => key.status === 'active').length} · Archived: ${state.keys.keys.filter(key => key.status === 'archived').length}`;
  renderSavedKeys(); renderRecipientOptions(); renderKeyDetail(); updateWorkspaceKeys(); renderCandidates();
}
function renderSavedKeys() {
  const list = $('#saved-keys');
  const ownerSelected = state.selected.type === 'owner';
  const keys = state.keys?.keys || [];
  const friends = state.keys?.friends || [];
  const query = ($('#friend-search').value || '').toLowerCase();
  const active = keys.find(item => item.status === 'active');
  const ownerRow = active ? `<div class="saved-item ${ownerSelected ? 'selected' : ''}" data-type="owner"><div class="avatar">♙</div><div class="saved-meta"><strong>Active Key</strong><small>${escapeHtml(active.id)}</small></div><span class="badge">Active</span></div>` : '<p class="empty-state">No active key pair.</p>';
  const archivedRows = keys.filter(item => item.status === 'archived').map(item => `<div class="saved-item archived-key ${state.selected.id === item.id ? 'selected' : ''}" data-type="archive" data-id="${escapeHtml(item.id)}"><div class="avatar">K</div><div class="saved-meta"><strong>${escapeHtml(item.id)}</strong><small>Archived key pair</small></div><span class="badge">Archived</span></div>`).join('');
  const friendRows = friends.filter(friend => friend.name.toLowerCase().includes(query)).map(friend => `<div class="saved-item ${state.selected.id === friend.id ? 'selected' : ''}" data-type="friend" data-id="${friend.id}"><div class="avatar">♧</div><div class="saved-meta"><strong>${escapeHtml(friend.name)}</strong><small>${friend.key_id ? escapeHtml(friend.key_id) : 'Public key only'}</small></div><span class="badge">Contact</span><button class="item-menu" data-menu="${friend.id}" aria-label="Manage ${escapeHtml(friend.name)}">⋮</button></div>`).join('');
  list.innerHTML = `${ownerRow}${archivedRows}${friendRows || '<p class="empty-state">No saved public contacts yet.</p>'}`;
  $$('.saved-item', list).forEach(row => row.addEventListener('click', event => {
    if (event.target.closest('[data-menu]')) { openFriendMenu(Number(event.target.closest('[data-menu]').dataset.menu)); return; }
    state.selected = row.dataset.type === 'owner' ? { type: 'owner' } : row.dataset.type === 'friend' ? { type: 'friend', id: Number(row.dataset.id) } : { type: 'archive', id: row.dataset.id };
    renderSavedKeys(); renderKeyDetail();
  }));
}
function openFriendMenu(id) {
  const friend = state.keys.friends.find(item => item.id === id); if (!friend) return;
  const choice = prompt(`Manage ${friend.name}: type “edit” to update, “delete” to remove, or Cancel.`);
  if (!choice) return;
  if (choice.toLowerCase().startsWith('d')) {
    if (!confirm(`Remove ${friend.name}'s saved public key?`)) return;
    api(`/friends/${id}`, { method: 'DELETE' }).then(refreshKeys).then(() => toast('Public key removed.')).catch(error => toast(error.message));
  } else if (choice.toLowerCase().startsWith('e')) openFriendDialog(friend);
}
function renderRecipientOptions() {
  const select = $('#recipient-select'); if (!select) return;
  const previous = select.value;
  const active = state.keys?.owner;
  select.innerHTML = `${active ? `<option value="owner">My Key (You) — ${escapeHtml(active.id)}</option>` : '<option value="owner" disabled>Generate an active key first</option>'}${(state.keys?.friends || []).map(friend => `<option value="${friend.id}">${escapeHtml(friend.name)}${friend.key_id ? ` — ${escapeHtml(friend.key_id)}` : ' — no Key ID'}</option>`).join('')}`;
  if ([...select.options].some(option => option.value === previous)) select.value = previous;
}
function selectedRecipient() {
  const value = $('#recipient-select').value;
  if (value === 'owner') return { type: 'owner' };
  const friend = state.keys.friends.find(item => String(item.id) === value);
  return friend ? { type: 'friend', ...friend } : { type: 'owner' };
}
function updateMathSetup(mode, selectedKey = null) {
  const runState = state.executions[mode];
  if (mode === 'encrypt') {
    if (!selectedKey) {
      const selected = selectedRecipient();
      selectedKey = selected.type === 'friend'
        ? selected
        : state.keys?.owner;
    }
    $('#encrypt-variable-e').textContent = selectedKey?.e ?? '—';
    $('#encrypt-variable-n').textContent = selectedKey?.n ?? '—';
    const item = runState?.characterStarted
      ? runState.calculations[runState.completed]
      : runState?.completed
        ? runState.calculations[runState.completed - 1]
        : null;
    $('#encrypt-variable-m').textContent = item ? `M = ${item.input} (ASCII)` : 'Changes per character';
    const cipher = item && (runState.completed > item.index - 1 || runState.completed === runState.calculations.length)
      ? runState.result.values[item.index - 1]
      : null;
    $('#encrypt-variable-c').textContent = cipher === null ? 'To be calculated' : `C = ${cipher}`;
    return;
  }

  selectedKey = selectedKey || state.keys?.owner;
  const traceKey = runState?.calculations?.[0]?.power;
  $('#decrypt-variable-d').textContent = traceKey?.exponent ?? 'Shown after unlock';
  $('#decrypt-variable-n').textContent = traceKey?.modulus ?? selectedKey?.n ?? '—';
  const item = runState?.characterStarted
    ? runState.calculations[runState.completed]
    : runState?.completed
      ? runState.calculations[runState.completed - 1]
      : null;
  $('#decrypt-variable-c').textContent = item ? `C = ${item.input}` : 'Changes per character';
  const message = item && (runState.completed > item.index - 1 || runState.completed === runState.calculations.length)
    ? item.output
    : null;
  $('#decrypt-variable-m').textContent = message === null ? 'To be calculated' : `M = ${message} (ASCII)`;
}
function renderKeyDetail() {
  const selected = state.selected;
  const owner = selected.type === 'owner';
  const friend = selected.type === 'friend' ? state.keys.friends.find(item => item.id === selected.id) : null;
  const archived = selected.type === 'archive' ? state.keys.keys.find(item => item.id === selected.id) : null;
  const candidate = selected.type === 'candidate' ? state.candidates.find(item => item.candidate_id === selected.id) : null;
  if (selected.type === 'friend' && !friend || selected.type === 'archive' && !archived || selected.type === 'candidate' && !candidate) {
    state.selected = state.keys.owner ? { type: 'owner' } : { type: 'candidate', id: state.candidates[0]?.candidate_id };
    renderKeyDetail(); return;
  }
  $('#selected-title').textContent = `Selected Key Set — ${owner ? 'Active Key' : friend ? friend.name : archived ? archived.id : 'Temporary Candidate'}`;
  const cards = $('#key-cards');
  if (!state.keys.owner && owner) {
    cards.innerHTML = '<div class="empty-key">No active key pair. Generate, select and confirm a candidate.</div>';
    $('#key-log').innerHTML = '<p class="log-comment">Private key components are encrypted at rest and never returned by the archive endpoint.</p>';
    $('#key-success').classList.add('hidden');
    $('#information-tab').innerHTML = '<p>Generate one or more temporary candidates, then confirm one to activate it.</p>';
    return;
  }
  if (friend) {
    cards.innerHTML = `<div class="key-card"><h3>🔒 &nbsp; Public Key</h3><div class="key-big">(${friend.e}, ${friend.n})</div><div class="muted">(e, n)</div></div><div class="key-card params"><h3>◇ &nbsp; Key Parameters</h3><div class="key-values">e = <b>${friend.e}</b><br>n = <b>${friend.n}</b></div></div>`;
    $('#key-log').innerHTML = `<p>RSA public key: (e, n) = (${friend.e}, ${friend.n})</p><p>Recipient Key ID: ${escapeHtml(friend.key_id || 'Not provided')}</p><p>Private key material is held by the key owner.</p>`;
    $('#key-success').classList.add('hidden');
    $('#information-tab').innerHTML = `<h3>${escapeHtml(friend.name)} — Public contact</h3><p>Public key: (${friend.e}, ${friend.n})</p><p>Key ID: ${escapeHtml(friend.key_id || 'Not provided')}</p><p>Only public key material is stored.</p>`;
    return;
  }
  if (candidate) {
    const k = candidate.public_key;
    cards.innerHTML = `<div class="key-card"><h3>Temporary Public Key</h3><div class="key-big">(${k.e}, ${k.n})</div><div class="muted">Not yet in archive · no permanent Key ID</div></div>`;
    const logRows = candidate.calculations.map(step => `<div class="math-step"><b>${step.number}</b><span><b>${escapeHtml(step.title)}:</b> ${escapeHtml(step.formula)}${step.steps?.length ? `<details><summary>Extended Euclidean Algorithm (${step.steps.length} divisions)</summary>${step.steps.map(row => `<div>${row.a} = ${row.quotient} × ${row.b} + ${row.remainder}</div>`).join('')}</details>` : ''}</span></div>`).join('');
    $('#key-log').innerHTML = `<p>Temporary candidate calculation (private values visible only during this authenticated generation workflow)</p>${logRows}`;
    $('#key-success').classList.add('hidden');
    $('#information-tab').innerHTML = '<p>Confirm this candidate to assign a permanent Key ID and protect its private components.</p>';
    return;
  }
  const k = owner ? state.keys.owner : archived;
  if (!k) { renderKeyDetail(); return; }
  cards.innerHTML = `<div class="key-card"><h3>Public Key ${owner ? '· Active' : '· Archived'}</h3><div class="muted">Key ID: ${escapeHtml(k.id)}</div><div class="key-big">(${k.e}, ${k.n})</div><div class="muted">(e, n)</div></div><div class="key-card params"><h3>Private Key Protection</h3><div class="key-values">Private components are encrypted at rest and are unlocked only when the account password is supplied for decryption.</div></div>`;
  cards.insertAdjacentHTML('beforeend', `<div class="archive-key-actions">${owner ? '<button id="copy-public-key">Copy Public Key</button>' : `<button id="activate-archived-key" class="primary">Make Active</button><button id="delete-archived-key" class="danger">Delete Archived Key</button>`}</div>`);
  if (owner) $('#copy-public-key').addEventListener('click', () => navigator.clipboard.writeText(JSON.stringify({ app: 'RSA Studio', version: '1.0', type: 'public-key', key_id: k.id, e: k.e, n: k.n }, null, 2)).then(() => toast('Public key package copied.')).catch(() => toast('Could not access the clipboard.')));
  if (archived) {
    $('#activate-archived-key').addEventListener('click', async () => { try { await api(`/keys/${encodeURIComponent(k.id)}/activate`, { method: 'PUT' }); await refreshKeys(); state.selected = { type: 'owner' }; renderSavedKeys(); renderKeyDetail(); toast('Key activated. The previous active key is archived.'); } catch (error) { toast(error.message); } });
    $('#delete-archived-key').addEventListener('click', async () => { if (!confirm('Permanently delete this archived private key? Messages encrypted for it may no longer be decryptable.')) return; try { await api(`/keys/${encodeURIComponent(k.id)}`, { method: 'DELETE' }); await refreshKeys(); state.selected = { type: 'owner' }; renderSavedKeys(); renderKeyDetail(); toast('Archived key deleted.'); } catch (error) { toast(error.message); } });
  }
  $('#key-log').innerHTML = `<p>Public key: (e, n) = (${k.e}, ${k.n})</p><p>Key ID: ${escapeHtml(k.id)}</p><p>Status: ${k.status}</p>`;
  $('#key-log').insertAdjacentHTML('beforeend', '<button type="button" id="show-key-generation-log">Unlock key-generation calculations</button>');
  $('#show-key-generation-log').addEventListener('click', () => { state.pendingKeyLogId = k.id; $('#key-log-password').value = ''; $('#key-log-unlock-dialog').showModal(); });
  $('#key-success').classList.remove('hidden');
  $('#information-tab').innerHTML = `<h3>${owner ? 'Active' : 'Archived'} key pair</h3><p>Key ID: ${escapeHtml(k.id)}</p><p>Public key: (${k.e}, ${k.n})</p><p>Private components remain encrypted in the archive.</p>`;
}
function updateWorkspaceKeys() {
  const owner = state.keys?.owner;
  if (owner) {
    $('#encrypt-params').innerHTML = `Key parameters for My Key: &nbsp; e = <b>${owner.e}</b> &nbsp; n = <b>${owner.n}</b>`;
    $('#decrypt-params').textContent = `Active private key: ${owner.id} · password required to unlock`;
  } else {
    $('#encrypt-params').textContent = 'No active owner key. Confirm a key pair in Key Management.';
    $('#decrypt-params').textContent = 'No active private key available. Confirm a key pair in Key Management.';
  }
  updateMathSetup('encrypt');
  updateMathSetup('decrypt');
}

async function generateKeys() {
  $('#generate-keys').disabled = true; $('#generate-keys').textContent = 'Generating keys…';
  try {
    const result = await post('/generate-keys');
    const payload = await api('/keys/candidates'); state.candidates = payload.candidates;
    state.selected = { type: 'candidate', id: result.candidate.candidate_id };
    renderCandidates(); renderKeyDetail(); toast(result.message);
  }
  catch (error) { toast(error.message); }
  finally { $('#generate-keys').disabled = false; $('#generate-keys').innerHTML = '⊕ &nbsp; Generate Candidate'; }
}

function renderCandidates() {
  const container = $('#temporary-candidates');
  if (!container) return;
  if (!state.candidates.length) container.innerHTML = '<p class="empty-state">No temporary candidates.</p>';
  else container.innerHTML = state.candidates.map((item, index) => {
    const checked = state.selectedCandidateIds?.includes(item.candidate_id) || false;
    const active = state.activeCandidateId === item.candidate_id || (!state.activeCandidateId && checked);
    return `<article class="temporary-candidate"><header><input type="checkbox" data-candidate-select="${item.candidate_id}" ${checked ? 'checked' : ''} aria-label="Select candidate ${index + 1}"><button type="button" class="candidate-open" data-candidate-open="${item.candidate_id}">Candidate ${index + 1}</button><button type="button" class="candidate-remove" data-candidate-remove="${item.candidate_id}" aria-label="Remove candidate">×</button></header><code>(e, n) = (${item.public_key.e}, ${item.public_key.n})</code><label><input type="radio" name="active-candidate" data-candidate-active="${item.candidate_id}" ${active ? 'checked' : ''}> Make active on save</label></article>`;
  }).join('');
  container.querySelectorAll('[data-candidate-select]').forEach(input => input.addEventListener('change', () => {
    state.selectedCandidateIds ||= [];
    const id = input.dataset.candidateSelect;
    state.selectedCandidateIds = input.checked ? [...new Set([...state.selectedCandidateIds, id])] : state.selectedCandidateIds.filter(item => item !== id);
    if (input.checked && !state.activeCandidateId) state.activeCandidateId = id;
    if (!input.checked && state.activeCandidateId === id) state.activeCandidateId = state.selectedCandidateIds[0] || null;
    renderCandidates();
  }));
  container.querySelectorAll('[data-candidate-active]').forEach(input => input.addEventListener('change', () => { state.activeCandidateId = input.dataset.candidateActive; state.selectedCandidateIds ||= []; if (!state.selectedCandidateIds.includes(state.activeCandidateId)) state.selectedCandidateIds.push(state.activeCandidateId); renderCandidates(); }));
  container.querySelectorAll('[data-candidate-open]').forEach(button => button.addEventListener('click', () => { state.selected = { type: 'candidate', id: button.dataset.candidateOpen }; renderKeyDetail(); }));
  container.querySelectorAll('[data-candidate-remove]').forEach(button => button.addEventListener('click', async () => {
    try { await api(`/keys/candidates/${button.dataset.candidateRemove}`, { method: 'DELETE' }); state.candidates = (await api('/keys/candidates')).candidates; state.selectedCandidateIds = (state.selectedCandidateIds || []).filter(id => id !== button.dataset.candidateRemove); if (state.activeCandidateId === button.dataset.candidateRemove) state.activeCandidateId = state.selectedCandidateIds[0] || null; renderCandidates(); toast('Temporary candidate discarded.'); }
    catch (error) { toast(error.message); }
  }));
  $('#confirm-candidates').disabled = !state.candidates.length;
  $('#clear-candidates').disabled = !state.candidates.length;
}

function parseCiphertext() {
  const raw = $('#ciphertext').value.trim();
  if (!raw) throw new Error('Enter comma-separated ciphertext values.');
  if (raw.startsWith('{')) {
    const message = parseMessagePackage(raw);
    return message.ciphertext;
  }
  const tokens = raw.split(',').map(token => token.trim());
  if (tokens.some(token => !token)) throw new Error('Separate each ciphertext number with a comma.');
  return tokens.map(token => {
    if (state.inputFormat === 'hex') {
      const clean = token.replace(/^0x/i, '');
      if (!/^[0-9a-f]+$/i.test(clean)) throw new Error('Hex ciphertext must contain hexadecimal values separated by commas.');
      const number = parseInt(clean, 16); if (!Number.isSafeInteger(number)) throw new Error('Ciphertext value is too large.'); return number;
    }
    if (!/^\d+$/.test(token)) throw new Error('Decimal ciphertext must contain whole numbers separated by commas.');
    const number = Number(token); if (!Number.isSafeInteger(number)) throw new Error('Ciphertext value is too large.'); return number;
  });
}
function parseMessagePackage(raw) {
  let message;
  try { message = JSON.parse(raw); } catch { throw new Error('The encrypted message package is not valid JSON.'); }
  if (message.app !== 'RSA Studio' || message.version !== '1.0' || message.algorithm !== 'RSA-TEXTBOOK-CHARACTER' || message.encoding !== 'integer-array' || !Array.isArray(message.ciphertext) || !message.ciphertext.length) {
    throw new Error('The package is incomplete or uses an unsupported RSA Studio message format.');
  }
  if (typeof message.key_id !== 'string' || !/^K[0-9A-F]{32}$/.test(message.key_id)) throw new Error('This message package has no valid recipient Key ID.');
  if (message.recipient_public_key !== undefined
      && (!message.recipient_public_key || !Number.isSafeInteger(message.recipient_public_key.e)
          || !Number.isSafeInteger(message.recipient_public_key.n))) {
    throw new Error('The package contains invalid recipient public-key values.');
  }
  if (message.ciphertext.some(value => !Number.isSafeInteger(value) || value < 0)) throw new Error('The package contains invalid ciphertext values.');
  return message;
}
async function verifyMessageChecksum(message) {
  if (!message.checksum_sha256) return;
  const bytes = new TextEncoder().encode(JSON.stringify(message.ciphertext));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const actual = [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, '0')).join('');
  if (actual !== message.checksum_sha256) throw new Error('The package checksum does not match its ciphertext. The message may be incomplete or corrupted.');
}
function base64UrlEncode(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = ''; bytes.forEach(value => binary += String.fromCharCode(value));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64UrlDecode(text) {
  const normalized = text.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(normalized + '='.repeat((4 - normalized.length % 4) % 4));
  return new TextDecoder().decode(Uint8Array.from(binary, char => char.charCodeAt(0)));
}
async function buildMessagePackage(runState) {
  const recipient = runState.result.recipient;
  if (!recipient?.key_id) {
    $('#message-information').innerHTML = '<strong>Message information:</strong> This saved contact has no recipient Key ID. Copy the ciphertext, or update the contact with the recipient’s Key ID to create an automatically decryptable package.';
    $('#message-information').classList.remove('hidden');
    $('#sharing-actions').classList.add('hidden');
    return;
  }
  const values = runState.result.values;
  const checksum = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(values))))].map(value => value.toString(16).padStart(2, '0')).join('');
  const message = { app: 'RSA Studio', version: '1.0', algorithm: 'RSA-TEXTBOOK-CHARACTER', key_id: recipient.key_id,
    recipient_public_key: { e: recipient.e, n: recipient.n }, encoding: 'integer-array', ciphertext: values, checksum_sha256: checksum };
  runState.messagePackage = message;
  state.messagePackage = message;
  $('#message-information').innerHTML = `<strong>Message information</strong><br>Recipient: ${escapeHtml(recipient.name)}<br>Key ID: ${escapeHtml(recipient.key_id)}<br>Algorithm: ${message.algorithm} · Encoding: ${message.encoding}<br>Status: Complete · RSA Studio does not authenticate the sender.`;
  $('#message-information').classList.remove('hidden');
  $('#sharing-actions').classList.remove('hidden');
}
function displayValues(values) {
  return values.map(value => state.format === 'hex' ? `0x${Number(value).toString(16).toUpperCase()}` : value).join(', ');
}
function calculationLines(mode, item) {
  const power = item.power;
  const character = mode === 'encrypt' ? item.character : String.fromCharCode(item.output);
  const exponentName = mode === 'encrypt' ? 'e' : 'd';
  const resultSymbol = mode === 'encrypt' ? 'C' : 'M';
  const given = mode === 'encrypt'
    ? `M = ${item.input} (ASCII value of '${escapeHtml(character)}')`
    : `C = ${item.input} (ciphertext value)`;
  return [
    { kind: 'given', number: '01', label: 'Given', formula: given, technical: given },
    { kind: 'substitution', number: '02', label: 'Substitution', formula: `${resultSymbol} = ${item.input}<sup>${power.exponent}</sup> mod ${power.modulus}`, technical: `${resultSymbol} = ${item.input}^${power.exponent} mod ${power.modulus}` },
    { kind: 'binary', number: '03', label: 'Binary decomposition', formula: `${exponentName} = ${power.exponent} = ${power.binary}<sub>2</sub>`, technical: `${exponentName} = ${power.exponent} = ${power.binary} (binary)` },
    ...power.steps.map((step, stepIndex) => ({
      kind: 'operation',
      number: String(stepIndex + 4).padStart(2, '0'),
      bit: step.bit,
      bitIndex: step.bit_index,
      basePower: step.power,
      operation: step.operation,
      result: step.accumulator_after,
      nextPower: step.squared_power,
      technical: `${step.operation}${step.squared_power !== undefined ? `; square → ${step.squared_power}` : ''}`
    })),
    { kind: 'answer', number: String(power.steps.length + 4).padStart(2, '0'), label: 'Final answer', formula: mode === 'encrypt' ? `C = ${item.output}` : `M = ${item.output} (ASCII '${escapeHtml(character)}')`, technical: `${resultSymbol} = ${item.output}` }
  ];
}

function renderCalculationRows(mode, runState) {
  const container = $(`#${mode}-rows`);
  const calculations = runState.calculations;
  const visibleCount = runState.completed + (runState.characterStarted ? 1 : 0);
  if (visibleCount === 0) {
    container.innerHTML = `<p class="empty-state">${mode === 'encrypt' ? 'Enter a message, choose a recipient, and encrypt to see the calculations.' : 'Paste ciphertext generated for your key and decrypt to follow each modular power.'}</p>`;
    return;
  }
  container.innerHTML = calculations.slice(0, visibleCount).map((item, index) => {
    const character = mode === 'encrypt' ? item.character : String.fromCharCode(item.output);
    const complete = index < runState.completed;
    const expanded = complete
      ? runState.expandedCharacters.has(index)
      : true;
    const lines = calculationLines(mode, item);
    const reachedLines = complete ? lines : lines.slice(0, runState.visibleLines);
    const given = reachedLines.find(line => line.kind === 'given');
    const substitution = reachedLines.find(line => line.kind === 'substitution');
    const binary = reachedLines.find(line => line.kind === 'binary');
    const operations = reachedLines.filter(line => line.kind === 'operation');
    const answer = reachedLines.find(line => line.kind === 'answer');
    const resultLabel = complete
      ? (mode === 'encrypt' ? `C = ${item.output}` : `M = ${item.output}`)
      : 'In progress';
    const operationRows = operations.map(line => `<tr><td class="step-cell">${line.number}</td><td><span class="bit-label">Bit ${line.bitIndex}: ${line.bit}</span><span class="operation-text">${escapeHtml(line.operation)}</span>${line.nextPower !== undefined ? `<span class="square-text">${line.basePower}<sup>2</sup> mod ${item.power.modulus} = ${line.nextPower}</span>` : ''}</td><td class="operation-result">${line.result}</td></tr>`).join('');
    const table = operations.length ? `<section class="math-phase"><h4>Repeated squaring</h4><div class="math-table-wrap"><table class="math-steps-table"><thead><tr><th>Step</th><th>Mathematical operation</th><th>Result</th></tr></thead><tbody>${operationRows}</tbody></table></div></section>` : '';
    const solution = `<div class="solution-content">${given ? `<section class="math-phase"><h4>Given</h4><p class="equation-line">${given.formula}</p></section>` : ''}${substitution ? `<section class="math-phase"><h4>Substitution</h4><p class="equation-line">${substitution.formula}</p></section>` : ''}${binary ? `<section class="math-phase"><h4>Binary decomposition</h4><p class="equation-line">${binary.formula}</p></section>` : ''}${table}${answer ? `<div class="final-answer"><span>Final answer</span><strong>${answer.formula}</strong></div>` : ''}</div>`;
    return `<article class="solution-character ${complete ? 'completed' : 'current'} ${expanded ? 'expanded' : ''}" data-index="${index}"><button type="button" class="solution-toggle" aria-expanded="${expanded}" data-completed="${complete}"><span class="solution-chevron">${expanded ? '▾' : '▸'}</span><span class="solution-heading">CHARACTER ${item.index} <span class="character-mark">— '${escapeHtml(character)}'</span></span><span class="solution-result">${resultLabel}${complete ? ' ✓' : ''}</span></button><div class="solution-body">${solution}</div></article>`;
  }).join('');
  $$('.solution-toggle', container).forEach(button => {
    if (button.dataset.completed !== 'true') return;
    button.addEventListener('click', () => {
      const index = Number(button.closest('.solution-character').dataset.index);
      const expanded = !runState.expandedCharacters.has(index);
      if (expanded) runState.expandedCharacters.add(index);
      else runState.expandedCharacters.delete(index);
      button.parentElement.classList.toggle('expanded', expanded);
      button.setAttribute('aria-expanded', String(expanded));
      $('.solution-chevron', button).textContent = expanded ? '▾' : '▸';
    });
  });
}

function renderTechnicalRows(mode, runState) {
  const container = $(`#technical-${mode}-rows`);
  const visibleCount = runState.completed + (runState.characterStarted ? 1 : 0);
  if (!visibleCount) {
    container.innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    return;
  }
  container.innerHTML = runState.calculations.slice(0, visibleCount).map((item, index) => {
    const complete = index < runState.completed;
    const lines = calculationLines(mode, item);
    const reached = complete ? lines : lines.slice(0, runState.visibleLines);
    const character = mode === 'encrypt' ? item.character : String.fromCharCode(item.output);
    return `<section class="technical-character"><h5>Character ${item.index}: '${escapeHtml(character)}'</h5><pre>${reached.map(line => `${line.number}  ${line.technical}`).join('\n')}</pre></section>`;
  }).join('');
}

function setExecutionControls(mode, running, paused, hasExecution = running) {
  const run = $(`#run-${mode}`), pause = $(`#pause-${mode}`), step = $(`#step-${mode}`);
  const cancel = $(`#cancel-${mode}`), complete = $(`#complete-${mode}`), reset = $(`#reset-${mode}`);
  run.disabled = running; pause.disabled = !running; step.disabled = !running;
  cancel.disabled = !running; complete.disabled = !running; reset.disabled = !hasExecution;
  pause.textContent = paused ? '▶  Resume' : 'Ⅱ  Pause';
}
function updateExecution(mode) {
  const runState = state.executions[mode]; if (!runState) return;
  const { calculations, completed } = runState, total = calculations.length;
  const current = runState.characterStarted ? completed + 1 : completed;
  const visibleCount = completed + (runState.characterStarted ? 1 : 0);
  const workspace = $(`#view-${mode}`);
  $('.position', workspace).textContent = `Character ${current} of ${total}`;
  $('.percent', workspace).textContent = `${Math.floor(completed / total * 100)}%`;
  $('.progress-fill', workspace).style.width = `${completed / total * 100}%`;
  $('.status', workspace).textContent = runState.cancelled ? 'Cancelled' : completed === total ? 'Completed' : runState.paused ? 'Paused' : 'Executing…';
  renderCalculationRows(mode, runState);
  renderTechnicalRows(mode, runState);
  updateMathSetup(mode, mode === 'encrypt' ? runState.recipientKey : runState.privateKey);
  if (mode === 'encrypt') {
    const visible = runState.result.values.slice(0, completed);
    const visibleAscii = calculations.slice(0, visibleCount).map(item => item.input);
    $('#encoding-values').textContent = visibleAscii.length ? JSON.stringify(visibleAscii) : 'Your character codes will appear here.';
    $('#encrypt-output').textContent = displayValues(visible) || 'Ciphertext appears as each character is processed.';
    $('#cipher-progress').textContent = `[${displayValues(visible)}${completed < total && visible.length ? ', …' : completed < total ? '…' : ''}]`;
  } else {
    const visible = runState.result.text.slice(0, completed);
    const visibleCipher = calculations.slice(0, visibleCount).map(item => item.input);
    $('#decrypt-encoding-values').textContent = visibleCipher.length ? JSON.stringify(visibleCipher) : 'Values appear as execution reaches each character.';
    $('#decrypt-output').textContent = visible || 'Recovered text appears as each value is processed.';
    $('#plain-progress').textContent = JSON.stringify(visible);
  }
  if (runState.cancelled || completed === total) {
    runState.paused = true;
    clearTimeout(runState.timer);
    runState.timer = null;
    setExecutionControls(mode, false, true, true);
    if (completed === total && !runState.completionNotified) {
      runState.completionNotified = true;
      toast(mode === 'decrypt' ? 'Decryption completed.' : 'Encryption completed.');
    }
    if (mode === 'encrypt' && completed === total && !runState.packageBuilt) {
      runState.packageBuilt = true;
      buildMessagePackage(runState).catch(error => toast(error.message));
    }
  } else {
    setExecutionControls(mode, true, runState.paused);
  }
    if (completed === total && !runState.historyRecorded) {
      runState.historyRecorded = true;
      const logEntry = { mode, label: mode === 'encrypt' ? `Recipient: ${runState.result.recipient.name}` : `Key: ${runState.result.key_id}`,
        recipient_key_id: mode === 'encrypt' ? runState.result.recipient.key_id : runState.result.key_id,
        input_text: runState.logInput,
        output_text: mode === 'encrypt' ? JSON.stringify(runState.result.values) : runState.result.text };
      post('/work-log', logEntry).then(refreshWorkLogs).catch(error => toast(`Work log could not be saved: ${error.message}`));
    }
}
function advanceOne(mode) {
  const runState = state.executions[mode]; if (!runState || runState.completed >= runState.calculations.length) return;
  if (runState.cancelled) return;
  const item = runState.calculations[runState.completed];
  if (!runState.characterStarted) {
    // Opening the next character starts a fresh accordion section.
    runState.expandedCharacters.clear();
    runState.characterStarted = true;
    runState.visibleLines = 1;
  } else {
    const lineCount = calculationLines(mode, item).length;
    if (runState.visibleLines < lineCount) runState.visibleLines += 1;
    if (runState.visibleLines >= lineCount) {
      runState.completed += 1;
      runState.characterStarted = false;
      runState.visibleLines = 0;
    }
  }
  updateExecution(mode);
}
function tick(mode, runId) {
  const runState = state.executions[mode];
  if (!runState || (runId !== undefined && runState.id !== runId) || runState.cancelled || runState.paused || runState.completed >= runState.calculations.length) return;
  advanceOne(mode);
  if (!runState.cancelled && !runState.paused && runState.completed < runState.calculations.length) {
    const currentRunId = runState.id;
    runState.timer = setTimeout(() => tick(mode, currentRunId), runState.speed);
  }
}
async function runExecution(mode) {
  const workspace = $(`#view-${mode}`);
  const runButton = $(`#run-${mode}`);
  clearTimeout(state.executions[mode]?.timer);
  state.executions[mode] = null;
  updateMathSetup(mode);
  setExecutionControls(mode, false, true);
  runButton.disabled = true;
  $('.status', workspace).textContent = 'Preparing…';
  $('.position', workspace).textContent = 'Character 0 of 0';
  $('.percent', workspace).textContent = '0%';
  $('.progress-fill', workspace).style.width = '0%';
  if (mode === 'encrypt') {
    $('#sharing-actions').classList.add('hidden'); $('#message-information').classList.add('hidden');
    state.messagePackage = null;
    $('#encrypt-rows').innerHTML = '<p class="empty-state">Preparing the calculation sequence…</p>';
    $('#technical-encrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    $('#encrypt-output').textContent = 'Encrypting…';
    $('#encoding-values').textContent = 'Your character codes will appear here.';
    $('#cipher-progress').textContent = '[]';
  } else {
    $('#decrypt-rows').innerHTML = '<p class="empty-state">Preparing the calculation sequence…</p>';
    $('#technical-decrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    $('#decrypt-output').textContent = 'Decrypting…';
    $('#plain-progress').textContent = '""';
    $('#decrypt-encoding-values').textContent = 'Values appear as execution reaches each character.';
  }
  try {
    const inputText = mode === 'decrypt' ? $('#ciphertext').value.trim() : '';
    const incomingPackage = inputText.startsWith('{') ? parseMessagePackage(inputText) : null;
    if (incomingPackage) await verifyMessageChecksum(incomingPackage);
    const payload = mode === 'encrypt'
      ? { mode, plaintext: $('#plaintext').value, recipient_id: $('#recipient-select').value }
      : { mode, ciphertext: parseCiphertext(), key_id: incomingPackage?.key_id,
          recipient_public_key: incomingPackage?.recipient_public_key, password: $('#decrypt-password').value };
    const result = await post('/run-execution', payload);
    if (mode === 'decrypt') $('#decrypt-password').value = '';
    const calculations = result.calculations;
    if (!calculations.length) throw new Error('There is nothing to execute.');
    if (mode === 'encrypt') {
      const recipient = result.recipient;
      $('#encrypt-params').innerHTML = `Recipient: <b>${escapeHtml(recipient.name)}</b> &nbsp; Public key (e, n) = (<b>${recipient.e}</b>, <b>${recipient.n}</b>)`;
      updateMathSetup(mode, recipient);
    } else {
      $('#decrypt-params').textContent = `Using ${result.key_status} key ${result.key_id} · protected key unlocked for this operation`;
      $('#decrypt-package-information').innerHTML = `<strong>Private key identified</strong><br>Key ID: ${escapeHtml(result.key_id)} · Status: ${escapeHtml(result.key_status)}<br>Private key decrypted in server memory for this operation.`;
      $('#decrypt-package-information').classList.remove('hidden');
      updateMathSetup(mode, { d: calculations[0].power.exponent, n: calculations[0].power.modulus });
    }
    const speed = Number($('.speed', workspace).value);
    state.executions[mode] = { id: ++executionSequence, result, calculations, logInput: mode === 'encrypt' ? $('#plaintext').value : inputText, recipientKey: mode === 'encrypt' ? result.recipient : null, privateKey: mode === 'decrypt' ? { d: calculations[0].power.exponent, n: calculations[0].power.modulus } : null, completed: 0, characterStarted: false, visibleLines: 0, expandedCharacters: new Set(), paused: false, cancelled: false, completionNotified: false, historyRecorded: false, speed, timer: null };
    if (mode === 'encrypt') { $('#encrypt-output').textContent = 'Encrypting…'; $('#cipher-progress').textContent = '[…]'; }
    else { $('#decrypt-output').textContent = 'Decrypting…'; $('#plain-progress').textContent = '"…"'; }
    updateExecution(mode); tick(mode, state.executions[mode].id);
  } catch (error) {
    $('.status', workspace).textContent = 'Ready';
    if (mode === 'encrypt') {
      $('#encrypt-rows').innerHTML = '<p class="empty-state">Enter a message, choose a recipient, and encrypt to see the calculations.</p>';
      $('#technical-encrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
      $('#encrypt-output').textContent = 'Your ciphertext will appear here.';
    } else {
      $('#decrypt-rows').innerHTML = '<p class="empty-state">Paste ciphertext generated for your key and decrypt to follow each modular power.</p>';
      $('#technical-decrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
      $('#decrypt-output').textContent = 'Your recovered message will appear here.';
      $('#decrypt-encoding-values').textContent = 'Values appear as execution reaches each character.';
    }
    updateMathSetup(mode);
    setExecutionControls(mode, false, true);
    toast(error.message);
    if (mode === 'decrypt') $('#decrypt-password').value = '';
  } finally {
    if (!state.executions[mode]) runButton.disabled = false;
  }
}
function pauseExecution(mode) {
  const runState = state.executions[mode]; if (!runState || runState.cancelled || runState.completed >= runState.calculations.length) return;
  runState.paused = !runState.paused; clearTimeout(runState.timer); runState.timer = null; updateExecution(mode);
  if (!runState.paused) {
    const runId = runState.id;
    runState.timer = setTimeout(() => tick(mode, runId), runState.speed);
  }
}
function stepExecution(mode) {
  const runState = state.executions[mode]; if (!runState || runState.cancelled || runState.completed >= runState.calculations.length) return;
  runState.paused = true; clearTimeout(runState.timer); runState.timer = null; advanceOne(mode);
}
function cancelExecution(mode) {
  const runState = state.executions[mode]; if (!runState || runState.cancelled || runState.completed >= runState.calculations.length) return;
  clearTimeout(runState.timer);
  runState.timer = null;
  runState.paused = true;
  runState.cancelled = true;
  updateExecution(mode);
}
function completeExecution(mode) {
  const runState = state.executions[mode]; if (!runState || runState.cancelled || runState.completed >= runState.calculations.length) return;
  clearTimeout(runState.timer);
  runState.timer = null;
  runState.paused = true;
  runState.characterStarted = false;
  runState.visibleLines = 0;
  runState.completed = runState.calculations.length;
  runState.expandedCharacters.clear();
  updateExecution(mode);
}
function resetExecution(mode) {
  const runState = state.executions[mode]; if (!runState) return;
  runState.paused = true; clearTimeout(runState.timer);
  state.executions[mode] = null;
  const workspace = $(`#view-${mode}`);
  setExecutionControls(mode, false, true, false);
  $('.position', workspace).textContent = 'Character 0 of 0';
  $('.percent', workspace).textContent = '0%';
  $('.progress-fill', workspace).style.width = '0%';
  $('.status', workspace).textContent = 'Ready';
  if (mode === 'encrypt') {
    state.messagePackage = null;
    $('#sharing-actions').classList.add('hidden');
    $('#message-information').classList.add('hidden');
    $('#encrypt-rows').innerHTML = '<p class="empty-state">Enter a message, choose a recipient, and encrypt to see the calculations.</p>';
    $('#technical-encrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    $('#encrypt-output').textContent = 'Your ciphertext will appear here.';
    $('#encoding-values').textContent = 'Your character codes will appear here.';
    $('#cipher-progress').textContent = '[]';
  } else {
    $('#decrypt-password').value = '';
    $('#decrypt-rows').innerHTML = '<p class="empty-state">Paste ciphertext generated for your key and decrypt to follow each modular power.</p>';
    $('#technical-decrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    $('#decrypt-output').textContent = 'Your recovered message will appear here.';
    $('#plain-progress').textContent = '""';
    $('#decrypt-encoding-values').textContent = 'Values appear as execution reaches each character.';
  }
  updateMathSetup(mode);
}

function openFriendDialog(friend = null) {
  $('#friend-form').reset(); $('#friend-id').value = friend?.id || '';
  $('#friend-name').value = friend?.name || ''; $('#friend-e').value = friend?.e || ''; $('#friend-n').value = friend?.n || '';
  $('#friend-key-id').value = friend?.key_id || '';
  $('#friend-package').value = '';
  $('#friend-dialog-title').textContent = friend ? 'Edit public key' : 'Add a public key';
  $('#friend-dialog').showModal();
}
function closeDialog(dialog) { dialog.close(); }

document.addEventListener('DOMContentLoaded', async () => {
  for (const id of ['login-password','register-password','register-confirm','decrypt-password','legacy-import-password','confirm-keys-password','key-log-password','password-current','password-new','password-confirm']) {
    const input = $(`#${id}`); if (!input) continue;
    const toggle = document.createElement('button'); toggle.type = 'button'; toggle.className = 'password-toggle'; toggle.textContent = 'Show'; toggle.setAttribute('aria-label', `Show ${id.replaceAll('-', ' ')}`);
    input.insertAdjacentElement('afterend', toggle);
    toggle.addEventListener('click', () => { const visible = input.type === 'text'; input.type = visible ? 'password' : 'text'; toggle.textContent = visible ? 'Show' : 'Hide'; toggle.setAttribute('aria-label', `${visible ? 'Show' : 'Hide'} ${id.replaceAll('-', ' ')}`); });
  }
  $('#auth-switch').addEventListener('click', () => {
    const registering = $('#register-form').classList.contains('hidden');
    $('#register-form').classList.toggle('hidden', !registering);
    $('#login-form').classList.toggle('hidden', registering);
    $('#auth-title').textContent = registering ? 'Create your RSA Studio account' : 'Sign in to your cryptography workspace';
    $('#auth-switch').textContent = registering ? 'Already have an account? Sign in' : 'Create an account';
    $('#auth-error').textContent = '';
  });
  $('#login-form').addEventListener('submit', event => {
    event.preventDefault();
    void runAuthSubmit(event.currentTarget, async () => {
      const payload = await post('/auth/login', { identifier: $('#login-identifier').value, password: $('#login-password').value });
      $('#login-password').value = ''; await finishSignIn(payload);
    }, 'Signing in…');
  });
  $('#register-form').addEventListener('submit', event => {
    event.preventDefault();
    if ($('#register-password').value !== $('#register-confirm').value) { $('#auth-error').textContent = 'Passwords do not match.'; return; }
    void runAuthSubmit(event.currentTarget, async () => {
      const payload = await post('/auth/register', { username: $('#register-username').value, email: $('#register-email').value, password: $('#register-password').value, confirm_password: $('#register-confirm').value });
      $('#register-password').value = ''; $('#register-confirm').value = ''; await finishSignIn(payload);
    }, 'Creating account…');
  });
  $('#logout-button').addEventListener('click', async () => {
    try { await post('/auth/logout'); } catch (error) { toast(error.message); }
    try { state.csrfToken = (await api('/auth/state')).csrf_token; } catch {}
    clearWorkspaceForAccountSwitch(); state.user = null; showLogin();
  });
  $('#legacy-import-form').addEventListener('submit', async event => {
    event.preventDefault();
    try {
      await post('/auth/legacy-migration', { import: true, password: $('#legacy-import-password').value });
      $('#legacy-import-password').value = ''; $('#legacy-import-dialog').close(); await refreshKeys(); await handleIncomingLink(); toast('Existing RSA key and public contacts imported.');
    } catch (error) { toast(error.message); }
  });
  $('#legacy-start-fresh').addEventListener('click', async () => {
    const password = $('#legacy-import-password').value;
    if (!password) { $('#legacy-import-password').focus(); return; }
    try {
      await post('/auth/legacy-migration', { import: false, password });
      $('#legacy-import-password').value = ''; $('#legacy-import-dialog').close(); await refreshKeys(); await handleIncomingLink(); toast('Started with an empty account. Existing legacy records were left untouched.');
    } catch (error) { toast(error.message); }
  });
  $('#confirm-candidates').addEventListener('click', () => {
    state.selectedCandidateIds ||= [];
    if (!state.selectedCandidateIds.length) { toast('Select at least one candidate first.'); return; }
    if (!state.activeCandidateId || !state.selectedCandidateIds.includes(state.activeCandidateId)) { state.activeCandidateId = state.selectedCandidateIds[0]; renderCandidates(); }
    $('#confirm-keys-dialog').showModal();
  });
  $('#confirm-keys-close').addEventListener('click', () => closeDialog($('#confirm-keys-dialog')));
  $('#confirm-keys-cancel').addEventListener('click', () => closeDialog($('#confirm-keys-dialog')));
  $('#confirm-keys-form').addEventListener('submit', async event => {
    event.preventDefault();
    try {
      const response = await post('/keys/confirm', { candidate_ids: state.selectedCandidateIds || [], active_candidate_id: state.activeCandidateId, password: $('#confirm-keys-password').value });
      $('#confirm-keys-password').value = ''; $('#confirm-keys-dialog').close(); state.selectedCandidateIds = []; state.activeCandidateId = null; state.selected = { type: 'owner' };
      await refreshKeys(); toast(response.message);
    } catch (error) {
      $('#confirm-keys-password').value = '';
      if (error.message.includes('archive limit')) $('#key-limit-dialog').showModal(); else toast(error.message);
    }
  });
  $('#clear-candidates').addEventListener('click', async () => { try { await api('/keys/candidates', { method: 'DELETE' }); state.candidates = []; state.selectedCandidateIds = []; state.activeCandidateId = null; renderCandidates(); state.selected = { type: 'owner' }; renderKeyDetail(); toast('Temporary candidates cleared.'); } catch (error) { toast(error.message); } });
  $('#key-limit-close').addEventListener('click', () => closeDialog($('#key-limit-dialog')));
  $('#key-limit-cancel').addEventListener('click', () => closeDialog($('#key-limit-dialog')));
  $('#manage-archive').addEventListener('click', () => { closeDialog($('#key-limit-dialog')); showView('keys'); });
  $('#key-log-unlock-close').addEventListener('click', () => closeDialog($('#key-log-unlock-dialog')));
  $('#key-log-unlock-cancel').addEventListener('click', () => closeDialog($('#key-log-unlock-dialog')));
  $('#key-log-unlock-form').addEventListener('submit', async event => {
    event.preventDefault();
    try {
      const result = await post(`/keys/${encodeURIComponent(state.pendingKeyLogId)}/generation-log`, { password: $('#key-log-password').value });
      $('#key-log-password').value = ''; closeDialog($('#key-log-unlock-dialog'));
      const rows = result.calculations.map(step => `<div class="math-step"><b>${step.number}</b><span><b>${escapeHtml(step.title)}:</b> ${escapeHtml(step.formula)}${step.steps?.length ? `<details><summary>Extended Euclidean Algorithm (${step.steps.length} divisions)</summary>${step.steps.map(row => `<div>${row.a} = ${row.quotient} × ${row.b} + ${row.remainder}</div>`).join('')}</details>` : ''}</span></div>`).join('');
      $('#key-log').innerHTML = `<p>Private key-generation calculations · unlocked for this view</p>${rows}<button type="button" id="hide-key-generation-log">Hide calculations</button>`;
      $('#hide-key-generation-log').addEventListener('click', () => renderKeyDetail());
    } catch (error) { $('#key-log-password').value = ''; toast(error.message); }
  });
  $('#copy-package').addEventListener('click', async () => { if (!state.messagePackage) return; try { await navigator.clipboard.writeText(JSON.stringify(state.messagePackage, null, 2)); toast('Encrypted message package copied.'); } catch { toast('Could not access the clipboard.'); } });
  $('#copy-ciphertext').addEventListener('click', async () => { const run = state.executions.encrypt; if (!run) return; try { await navigator.clipboard.writeText(displayValues(run.result.values)); toast('Ciphertext copied.'); } catch { toast('Could not access the clipboard.'); } });
  $('#share-link').addEventListener('click', async () => {
    if (!state.messagePackage) return;
    const encoded = base64UrlEncode(JSON.stringify(state.messagePackage));
    if (encoded.length > 6000) { toast('This package is too large for a shareable URL. Use Copy Encrypted Message or Download TXT instead.'); return; }
    const url = `${location.origin}${location.pathname}#message=${encoded}`;
    try { await navigator.clipboard.writeText(url); toast('Share link copied. The encrypted package is inside the URL fragment.'); } catch { toast('Could not access the clipboard.'); }
  });
  $('#download-package').addEventListener('click', () => {
    if (!state.messagePackage) return;
    const blob = new Blob([JSON.stringify(state.messagePackage, null, 2)], { type: 'text/plain;charset=utf-8' });
    const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = 'rsa-studio-message.txt'; link.click(); URL.revokeObjectURL(link.href);
  });
  $('#legacy-import-dialog').addEventListener('cancel', event => event.preventDefault());
  $$('.nav-button').forEach(button => button.addEventListener('click', () => showView(button.dataset.view)));
  const initialView = location.hash.slice(1); if (['encrypt', 'decrypt', 'keys'].includes(initialView)) showView(initialView);
  $('#plaintext').addEventListener('input', () => { $('#plain-count').textContent = $('#plaintext').value.length; });
  $('#ciphertext').addEventListener('input', () => {
    const raw = $('#ciphertext').value.trim();
    try {
      if (raw.startsWith('{')) {
        const message = parseMessagePackage(raw);
        $('#cipher-count').textContent = message.ciphertext.length;
        $('#decrypt-package-information').innerHTML = `<strong>Encrypted message detected</strong><br>Recipient Key ID: ${escapeHtml(message.key_id)}<br>Algorithm: ${escapeHtml(message.algorithm)} · Format: ${escapeHtml(message.version)}<br>Checksum will be checked before decryption.`;
        $('#decrypt-package-information').classList.remove('hidden');
      } else {
        $('#cipher-count').textContent = raw ? raw.split(',').filter(x => x.trim()).length : 0;
        $('#decrypt-package-information').classList.add('hidden');
      }
    } catch { $('#cipher-count').textContent = raw ? raw.split(',').filter(x => x.trim()).length : 0; $('#decrypt-package-information').classList.add('hidden'); }
  });
  $('#clear-plain').addEventListener('click', () => { $('#plaintext').value = ''; $('#plain-count').textContent = '0'; });
  $('#clear-cipher').addEventListener('click', () => { $('#ciphertext').value = ''; $('#cipher-count').textContent = '0'; $('#decrypt-package-information').classList.add('hidden'); });
  $('#recipient-select').addEventListener('change', () => updateMathSetup('encrypt'));
  $$('.format').forEach(button => button.addEventListener('click', () => { state.format = button.dataset.format; $$('.format').forEach(item => item.classList.toggle('active', item === button)); const runState = state.executions.encrypt; if (runState) updateExecution('encrypt'); }));
  $$('.input-format').forEach(button => button.addEventListener('click', () => { state.inputFormat = button.dataset.format; $('#cipher-format-label').textContent = button.dataset.format === 'hex' ? 'Hexadecimal' : 'Decimal'; $$('.input-format').forEach(item => item.classList.toggle('active', item === button)); }));
  $('#run-encrypt').addEventListener('click', () => runExecution('encrypt'));
  $('#run-decrypt').addEventListener('click', () => runExecution('decrypt'));
  for (const mode of ['encrypt', 'decrypt']) {
    $(`#pause-${mode}`).addEventListener('click', () => pauseExecution(mode));
    $(`#step-${mode}`).addEventListener('click', () => stepExecution(mode));
    $(`#cancel-${mode}`).addEventListener('click', () => cancelExecution(mode));
    $(`#complete-${mode}`).addEventListener('click', () => completeExecution(mode));
    $(`#reset-${mode}`).addEventListener('click', () => resetExecution(mode));
    $('.speed', $(`#view-${mode}`)).addEventListener('change', event => { if (state.executions[mode]) state.executions[mode].speed = Number(event.target.value); });
  }
  $('#generate-keys').addEventListener('click', generateKeys);
  $('#friend-search').addEventListener('input', renderSavedKeys);
  $('#add-friend-open').addEventListener('click', () => openFriendDialog());
  $('#friend-close').addEventListener('click', () => closeDialog($('#friend-dialog')));
  $('#friend-cancel').addEventListener('click', () => closeDialog($('#friend-dialog')));
  $('#friend-form').addEventListener('submit', async event => {
    event.preventDefault(); const id = $('#friend-id').value;
    const data = { name: $('#friend-name').value, e: Number($('#friend-e').value), n: Number($('#friend-n').value), key_id: $('#friend-key-id').value.trim() || null };
    try { await api(id ? `/friends/${id}` : '/friends', { method: id ? 'PUT' : 'POST', body: JSON.stringify(data) }); closeDialog($('#friend-dialog')); await refreshKeys(); toast('Public key saved.'); }
    catch (error) { toast(error.message); }
  });
  $('#friend-package').addEventListener('input', () => {
    const raw = $('#friend-package').value.trim(); if (!raw) return;
    try {
      const pkg = JSON.parse(raw);
      if (pkg.app !== 'RSA Studio' || pkg.version !== '1.0' || pkg.type !== 'public-key'
          || !Number.isSafeInteger(pkg.e) || !Number.isSafeInteger(pkg.n)
          || typeof pkg.key_id !== 'string' || !/^K[0-9A-F]{32}$/.test(pkg.key_id)) return;
      $('#friend-e').value = pkg.e; $('#friend-n').value = pkg.n; $('#friend-key-id').value = pkg.key_id;
    } catch { /* Allow partially pasted package text while the user is editing. */ }
  });
  $$('.tab').forEach(button => button.addEventListener('click', () => { $$('.tab').forEach(item => item.classList.toggle('active', item === button)); $('#generation-tab').classList.toggle('hidden', button.dataset.tab !== 'generation'); $('#information-tab').classList.toggle('hidden', button.dataset.tab !== 'information'); }));
  $('#settings-open').addEventListener('click', () => $('#settings-dialog').showModal());
  $('#settings-close').addEventListener('click', () => closeDialog($('#settings-dialog')));
  $('#settings-close-submit').addEventListener('click', event => { event.preventDefault(); closeDialog($('#settings-dialog')); });
  $('#password-update').addEventListener('click', async () => {
    if ($('#password-new').value !== $('#password-confirm').value) { toast('New passwords do not match.'); return; }
    try {
      const result = await post('/auth/password', { current_password: $('#password-current').value, new_password: $('#password-new').value });
      state.csrfToken = result.csrf_token;
      $('#password-current').value = ''; $('#password-new').value = ''; $('#password-confirm').value = '';
      toast(result.message);
    } catch (error) { $('#password-current').value = ''; toast(error.message); }
  });
  $('#dark-theme').addEventListener('change', event => { document.body.classList.toggle('dark', event.target.checked); localStorage.setItem('rsa-dark', event.target.checked ? '1' : '0'); });
  if (localStorage.getItem('rsa-dark') === '1') { document.body.classList.add('dark'); $('#dark-theme').checked = true; }
  const savedSpeed = localStorage.getItem('rsa-speed'); if (savedSpeed) { $$('.speed').forEach(select => select.value = savedSpeed); $('#default-speed').value = savedSpeed; }
  const savedFormat = localStorage.getItem('rsa-format'); if (savedFormat) { state.format = savedFormat; $('#default-format').value = savedFormat; $$('.format').forEach(button => button.classList.toggle('active', button.dataset.format === savedFormat)); }
  $$('.speed').forEach(select => select.addEventListener('change', () => localStorage.setItem('rsa-speed', select.value)));
  $('#default-speed').addEventListener('change', event => { $$('.speed').forEach(select => select.value = event.target.value); localStorage.setItem('rsa-speed', event.target.value); });
  $('#default-format').addEventListener('change', event => { state.format = event.target.value; localStorage.setItem('rsa-format', state.format); $$('.format').forEach(button => button.classList.toggle('active', button.dataset.format === state.format)); if (state.executions.encrypt) updateExecution('encrypt'); });
  await bootstrapAuth();
});
