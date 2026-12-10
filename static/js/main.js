/* RSA Studio browser interactions. All RSA arithmetic and traces come from Flask. */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { keys: null, selected: { type: 'owner' }, format: 'decimal', inputFormat: 'decimal', executions: {} };
let toastTimer;
let executionSequence = 0;

async function api(url, options = {}) {
  const response = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...options });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}
const post = (url, data = {}) => api(url, { method: 'POST', body: JSON.stringify(data) });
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
  renderSavedKeys(); renderRecipientOptions(); renderKeyDetail(); updateWorkspaceKeys();
}
function renderSavedKeys() {
  const list = $('#saved-keys');
  const ownerSelected = state.selected.type === 'owner';
  const friends = state.keys?.friends || [];
  const query = ($('#friend-search').value || '').toLowerCase();
  const ownerRow = `<div class="saved-item ${ownerSelected ? 'selected' : ''}" data-type="owner"><div class="avatar">♙</div><div class="saved-meta"><strong>My Key (You) 👑</strong><small>Public &amp; Private Key</small></div><span class="badge">Owner</span></div>`;
  const friendRows = friends.filter(friend => friend.name.toLowerCase().includes(query)).map(friend => `<div class="saved-item ${state.selected.id === friend.id ? 'selected' : ''}" data-type="friend" data-id="${friend.id}"><div class="avatar">♧</div><div class="saved-meta"><strong>${escapeHtml(friend.name)}</strong><small>Public Key Only</small></div><span class="badge">Friend</span><button class="item-menu" data-menu="${friend.id}" aria-label="Manage ${escapeHtml(friend.name)}">⋮</button></div>`).join('');
  list.innerHTML = `${ownerRow}${friendRows || (friends.length ? '' : '<p class="empty-state">No saved friends yet.</p>')}`;
  $$('.saved-item', list).forEach(row => row.addEventListener('click', event => {
    if (event.target.closest('[data-menu]')) { openFriendMenu(Number(event.target.closest('[data-menu]').dataset.menu)); return; }
    state.selected = row.dataset.type === 'owner' ? { type: 'owner' } : { type: 'friend', id: Number(row.dataset.id) };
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
  select.innerHTML = `<option value="owner">My Key (You)</option>${(state.keys?.friends || []).map(friend => `<option value="${friend.id}">${escapeHtml(friend.name)}</option>`).join('')}`;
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
  $('#decrypt-variable-d').textContent = selectedKey?.d ?? '—';
  $('#decrypt-variable-n').textContent = selectedKey?.n ?? '—';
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
  const owner = state.selected.type === 'owner';
  const friend = owner ? null : state.keys.friends.find(item => item.id === state.selected.id);
  if (!owner && !friend) { state.selected = { type: 'owner' }; renderKeyDetail(); return; }
  $('#selected-title').textContent = `Selected Key Set — ${owner ? 'My Key (You)' : friend.name}`;
  const cards = $('#key-cards');
  if (!state.keys.owner && owner) {
    cards.innerHTML = '<div class="empty-key">Generate your first key pair to see the public and private keys here.</div>';
    $('#key-log').innerHTML = '<p class="log-comment">// Generate your key pair to inspect every step.</p>';
    $('#key-success').classList.add('hidden');
    $('#information-tab').innerHTML = '<p>Owner key information will appear after key generation.</p>';
    return;
  }
  if (friend) {
    cards.innerHTML = `<div class="key-card"><h3>🔒 &nbsp; Public Key</h3><div class="key-big">(${friend.e}, ${friend.n})</div><div class="muted">(e, n)</div></div><div class="key-card params"><h3>◇ &nbsp; Key Parameters</h3><div class="key-values">e = <b>${friend.e}</b><br>n = <b>${friend.n}</b></div></div>`;
    $('#key-log').innerHTML = `<p class="log-comment">// Public key saved for ${escapeHtml(friend.name)}.</p><p>RSA public key: (e, n) = (${friend.e}, ${friend.n})</p><p>Private key material is not stored here.</p>`;
    $('#key-success').classList.add('hidden');
    $('#information-tab').innerHTML = `<h3>${escapeHtml(friend.name)} — Friend public key</h3><p>Public key: (${friend.e}, ${friend.n})</p><p>Key type: Public only</p><p>Private key: Not available (held by the key owner)</p>`;
    return;
  }
  const k = state.keys.owner;
  cards.innerHTML = `<div class="key-card"><h3>🔒 &nbsp; Public Key</h3><div class="muted">(e, n)</div><div class="key-big">(${k.e}, ${k.n})</div></div><div class="key-card private"><h3>♙ &nbsp; Private Key</h3><div class="muted">(d, n)</div><div class="key-big"><span id="private-display">••••••••</span><button class="text-button" id="toggle-private">Show</button></div></div><div class="key-card params"><h3>◇ &nbsp; Key Parameters</h3><div class="key-values">p = <b>${k.p}</b><br>q = <b>${k.q}</b><br>n = <b>${k.n}</b><br>φ(n) = <b>${k.phi}</b><br>e = <b>${k.e}</b><br>d = <b>${k.d}</b></div></div>`;
  $('#toggle-private').addEventListener('click', event => {
    const shown = event.currentTarget.dataset.shown === 'true';
    $('#private-display').textContent = shown ? '••••••••' : `(${k.d}, ${k.n})`;
    event.currentTarget.dataset.shown = String(!shown); event.currentTarget.textContent = shown ? 'Show' : 'Hide';
  });
  const logRows = (state.keys.calculations || []).map(step => `<div class="math-step"><b>${step.number}</b><span><b>${escapeHtml(step.title)}:</b> ${escapeHtml(step.formula)}${step.steps?.length ? `<details><summary>Extended Euclidean Algorithm (${step.steps.length} divisions)</summary>${step.steps.map(row => `<div>${row.a} = ${row.quotient} × ${row.b} + ${row.remainder}</div>`).join('')}</details>` : ''}</span></div>`).join('');
  $('#key-log').innerHTML = `<p class="log-comment">// RSA Key Generation</p><p class="log-comment">// Generate (e, n) and (d, n) using two distinct primes</p>${logRows}`;
  $('#key-success').classList.remove('hidden');
  $('#information-tab').innerHTML = `<h3>Owner key pair — stored locally</h3><p>Public key: (${k.e}, ${k.n})</p><p>Private key: (d = ${k.d}, n = ${k.n})</p><p>Prime factors p = ${k.p}, q = ${k.q}; φ(n) = ${k.phi}</p><p>Generation status: Validated</p>`;
}
function updateWorkspaceKeys() {
  const owner = state.keys?.owner;
  if (owner) {
    $('#encrypt-params').innerHTML = `Key parameters for My Key: &nbsp; e = <b>${owner.e}</b> &nbsp; n = <b>${owner.n}</b>`;
    $('#decrypt-params').innerHTML = `Private key parameters: &nbsp; d = <b>${owner.d}</b> &nbsp; n = <b>${owner.n}</b>`;
  } else {
    $('#encrypt-params').textContent = 'No owner key generated yet. Create your keys in Key Management.';
    $('#decrypt-params').textContent = 'No private key available. Create your keys in Key Management.';
  }
  updateMathSetup('encrypt');
  updateMathSetup('decrypt');
}

async function generateKeys() {
  $('#generate-keys').disabled = true; $('#generate-keys').textContent = 'Generating keys…';
  try { const result = await post('/generate-keys'); await refreshKeys(); renderKeyDetail(); toast(result.message); }
  catch (error) { toast(error.message); }
  finally { $('#generate-keys').disabled = false; $('#generate-keys').innerHTML = '⊕ &nbsp; Generate My Keys'; }
}

function parseCiphertext() {
  const raw = $('#ciphertext').value.trim();
  if (!raw) throw new Error('Enter comma-separated ciphertext values.');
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
  } else {
    setExecutionControls(mode, true, runState.paused);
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
    const payload = mode === 'encrypt'
      ? { mode, plaintext: $('#plaintext').value, recipient_id: $('#recipient-select').value }
      : { mode, ciphertext: parseCiphertext() };
    const result = await post('/run-execution', payload);
    const calculations = result.calculations;
    if (!calculations.length) throw new Error('There is nothing to execute.');
    if (mode === 'encrypt') {
      const recipient = result.recipient;
      $('#encrypt-params').innerHTML = `Recipient: <b>${escapeHtml(recipient.name)}</b> &nbsp; Public key (e, n) = (<b>${recipient.e}</b>, <b>${recipient.n}</b>)`;
      updateMathSetup(mode, recipient);
    } else {
      $('#decrypt-params').innerHTML = `Private key parameters: &nbsp; d = <b>${state.keys.owner.d}</b> &nbsp; n = <b>${state.keys.owner.n}</b>`;
      updateMathSetup(mode, state.keys.owner);
    }
    const speed = Number($('.speed', workspace).value);
    state.executions[mode] = { id: ++executionSequence, result, calculations, recipientKey: mode === 'encrypt' ? result.recipient : null, privateKey: mode === 'decrypt' ? state.keys.owner : null, completed: 0, characterStarted: false, visibleLines: 0, expandedCharacters: new Set(), paused: false, cancelled: false, completionNotified: false, speed, timer: null };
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
    $('#encrypt-rows').innerHTML = '<p class="empty-state">Enter a message, choose a recipient, and encrypt to see the calculations.</p>';
    $('#technical-encrypt-rows').innerHTML = '<p class="empty-state">Technical steps appear as execution reaches each character.</p>';
    $('#encrypt-output').textContent = 'Your ciphertext will appear here.';
    $('#encoding-values').textContent = 'Your character codes will appear here.';
    $('#cipher-progress').textContent = '[]';
  } else {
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
  $('#friend-dialog-title').textContent = friend ? 'Edit public key' : 'Add a public key';
  $('#friend-dialog').showModal();
}
function closeDialog(dialog) { dialog.close(); }

document.addEventListener('DOMContentLoaded', async () => {
  $$('.nav-button').forEach(button => button.addEventListener('click', () => showView(button.dataset.view)));
  const initialView = location.hash.slice(1); if (['encrypt', 'decrypt', 'keys'].includes(initialView)) showView(initialView);
  $('#plaintext').addEventListener('input', () => { $('#plain-count').textContent = $('#plaintext').value.length; });
  $('#ciphertext').addEventListener('input', () => { $('#cipher-count').textContent = $('#ciphertext').value.trim() ? $('#ciphertext').value.split(',').filter(x => x.trim()).length : 0; });
  $('#clear-plain').addEventListener('click', () => { $('#plaintext').value = ''; $('#plain-count').textContent = '0'; });
  $('#clear-cipher').addEventListener('click', () => { $('#ciphertext').value = ''; $('#cipher-count').textContent = '0'; });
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
    const data = { name: $('#friend-name').value, e: Number($('#friend-e').value), n: Number($('#friend-n').value) };
    try { await api(id ? `/friends/${id}` : '/friends', { method: id ? 'PUT' : 'POST', body: JSON.stringify(data) }); closeDialog($('#friend-dialog')); await refreshKeys(); toast('Public key saved.'); }
    catch (error) { toast(error.message); }
  });
  $$('.tab').forEach(button => button.addEventListener('click', () => { $$('.tab').forEach(item => item.classList.toggle('active', item === button)); $('#generation-tab').classList.toggle('hidden', button.dataset.tab !== 'generation'); $('#information-tab').classList.toggle('hidden', button.dataset.tab !== 'information'); }));
  $('#settings-open').addEventListener('click', () => $('#settings-dialog').showModal());
  $('#settings-close').addEventListener('click', () => closeDialog($('#settings-dialog')));
  $('#settings-close-submit').addEventListener('click', event => { event.preventDefault(); closeDialog($('#settings-dialog')); });
  $('#dark-theme').addEventListener('change', event => { document.body.classList.toggle('dark', event.target.checked); localStorage.setItem('rsa-dark', event.target.checked ? '1' : '0'); });
  if (localStorage.getItem('rsa-dark') === '1') { document.body.classList.add('dark'); $('#dark-theme').checked = true; }
  const savedSpeed = localStorage.getItem('rsa-speed'); if (savedSpeed) { $$('.speed').forEach(select => select.value = savedSpeed); $('#default-speed').value = savedSpeed; }
  const savedFormat = localStorage.getItem('rsa-format'); if (savedFormat) { state.format = savedFormat; $('#default-format').value = savedFormat; $$('.format').forEach(button => button.classList.toggle('active', button.dataset.format === savedFormat)); }
  $$('.speed').forEach(select => select.addEventListener('change', () => localStorage.setItem('rsa-speed', select.value)));
  $('#default-speed').addEventListener('change', event => { $$('.speed').forEach(select => select.value = event.target.value); localStorage.setItem('rsa-speed', event.target.value); });
  $('#default-format').addEventListener('change', event => { state.format = event.target.value; localStorage.setItem('rsa-format', state.format); $$('.format').forEach(button => button.classList.toggle('active', button.dataset.format === state.format)); if (state.executions.encrypt) updateExecution('encrypt'); });
  $('#reset-data').addEventListener('click', async () => { if (!confirm('Delete your local key pair and all saved friends? This cannot be undone.')) return; try { await post('/settings/reset'); state.executions = {}; await refreshKeys(); closeDialog($('#settings-dialog')); toast('Demonstration data reset.'); } catch (error) { toast(error.message); } });
  try { await refreshKeys(); } catch (error) { toast(error.message); }
});
