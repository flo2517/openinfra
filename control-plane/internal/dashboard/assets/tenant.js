// ADR-016 §2 tenant views: the caller's own workloads
// (GET /api/v1/my/workloads), a form to submit a new one
// (POST /api/v1/my/workloads), and a stop action per row
// (POST /api/v1/my/workloads/{id}/stop). All three have existed and been
// tested server-side since #92/#101; nothing rendered any of them, so a
// tenant had to reach them with curl and a bearer key -- the same gap
// operator.js closed for the operator tier (#107).
//
// IIFE-scoped for the reason documented at the top of auth.js: classic
// scripts share one global lexical environment, and a top-level
// declaration here would collide with app.js's/operator.js's.
(() => {
const $ = id => document.getElementById(id);
// row()/warn(): shared with operator.js via auth.js's window.openinfraDashboard
// (see that file for why they live there) -- no longer declared here, so
// a future edit to either can't drift between the two panels silently.
const { row, warn } = window.openinfraDashboard;

// Terminal or already-in-flight states: the stop button is disabled, not
// removed, so the row's layout doesn't jump as a workload progresses.
// FAILED is not here: a failed workload keeps its lease, and so its place in
// the quota, until the lease ends or the tenant stops it (LJ9).
const NON_STOPPABLE_STATES = new Set(['STOPPING', 'STOPPED', 'COMPLETED']);
const QUOTA_STILL_COUNTED_NOTE = 'Ce workload compte encore dans votre quota tant que vous ne l\'arrêtez pas.';
const FAILED_STOP_DELETES_NOTE = 'Arrêter un workload échoué supprime les données conservées pour lui.';

function authedFetch(path, options = {}) {
  const key = window.openinfraSession.key();
  const headers = Object.assign({}, options.headers, { authorization: 'Bearer ' + key });
  // ADR-037 §2: every credentialed call routes through
  // openinfraApiUrl(path) (config.js) instead of a hard-coded
  // same-origin-relative path, so it targets config.json's api_origin
  // once this bundle is served from a content-addressed gateway.
  return fetch(window.openinfraApiUrl(path), Object.assign({}, options, { headers }));
}

// cpuCell/ramCell/storageCell read Requirements the same way app.js's
// storageCell/bandwidthCell read Provider fields: Requirements is null
// (not a zeroed struct) when the stored definition could not be decoded,
// so that is shown as "—", never as "0" (see tenantviews.go's
// decodeRequirements doc comment).
function cpuCell(w) { return w.requirements ? w.requirements.cpu_cores : '—'; }
function ramCell(w) { return w.requirements ? `${w.requirements.ram_mb} Mo` : '—'; }
function storageCell(w) { return w.requirements ? `${w.requirements.storage_gb} Go` : '—'; }

async function stopWorkload(workloadID, button) {
  button.disabled = true;
  try {
    const response = await authedFetch(`/api/v1/my/workloads/${encodeURIComponent(workloadID)}/stop`, { method: 'POST' });
    if (!response.ok && response.status !== 409) throw new Error(`HTTP ${response.status}`);
    await loadWorkloads();
  } catch (error) {
    warn('tenant-workloads-warning', 'Impossible d\'arrêter ce workload -- réessayez.');
    button.disabled = false;
  }
}

function renderWorkloads(data) {
  warn('tenant-workloads-warning', '');
  const body = $('tenant-workloads');
  body.replaceChildren();
  const workloads = data.workloads || [];
  if (workloads.length === 0) {
    body.append(row(['—', 'Aucun workload soumis pour le moment.', '—', '—', '—', '—', '—', '—']));
    return;
  }
  for (const workload of workloads) {
    const tr = row([
      workload.workload_id,
      workload.state,
      workload.image,
      cpuCell(workload),
      ramCell(workload),
      storageCell(workload),
      workload.error_code ? `${workload.error_code} : ${workload.last_error || ''}` : '—',
    ]);
    if (workload.state === 'FAILED') {
      const note = document.createElement('small');
      note.textContent = ' ' + QUOTA_STILL_COUNTED_NOTE + ' ' + FAILED_STOP_DELETES_NOTE;
      tr.children[1].append(note);
    }
    const actionCell = document.createElement('td');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Arrêter';
    button.disabled = NON_STOPPABLE_STATES.has(workload.state);
    // A stop on a FAILED workload deletes its kept data, so it takes a second
    // click: the first only asks for confirmation.
    button.addEventListener('click', () => {
      if (workload.state === 'FAILED' && !button.dataset.confirmed) {
        button.dataset.confirmed = 'yes';
        button.textContent = 'Confirmer la suppression';
        return;
      }
      stopWorkload(workload.workload_id, button);
    });
    actionCell.append(button);
    tr.append(actionCell);
    body.append(tr);
  }
}

async function loadWorkloads() {
  try {
    const response = await authedFetch('/api/v1/my/workloads');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderWorkloads(await response.json());
  } catch (error) {
    warn('tenant-workloads-warning', 'Liste de mes workloads illisible -- les données affichées peuvent être obsolètes.');
  }
}

// submitWorkload posts the form's five fields as-is; every real validation
// (image pinned by digest, positive CPU/RAM, bounded duration, ...) is
// internal/workloadapi's validateSubmission, run server-side through the
// exact SubmitWorkload path a gRPC caller would hit -- this function's own
// checks are a UX nicety (fail fast, keep the network round trip for
// mistakes worth reporting precisely), never the actual authority on what
// is accepted.
// pendingSubmission is the request_id of the order the form is sending. It is
// kept across a timed-out or lost answer, so the retry is the same order and
// the server returns the workload it already created, and it is dropped only
// after a clear success or when the customer changes the order.
let pendingSubmission = null;

function newRequestID() {
  if (window.crypto && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function submitWorkload(event) {
  event.preventDefault();
  const submitButton = $('tenant-submit');
  const image = $('tenant-image').value.trim();
  const cpu = Number($('tenant-cpu').value);
  const ram = Number($('tenant-ram').value);
  const storage = Number($('tenant-storage').value);
  const duration = Number($('tenant-duration').value);
  const profile = $('tenant-profile').value;

  warn('tenant-submit-warning', '');
  $('tenant-submit-status').hidden = true;

  if (!image) { warn('tenant-submit-warning', 'L\'image est requise.'); return; }
  if (!(cpu > 0)) { warn('tenant-submit-warning', 'Le nombre de cœurs CPU doit être positif.'); return; }
  if (!(ram > 0)) { warn('tenant-submit-warning', 'La RAM (Mo) doit être positive.'); return; }
  if (storage < 0) { warn('tenant-submit-warning', 'Le stockage (Go) ne peut pas être négatif.'); return; }
  if (!(duration > 0)) { warn('tenant-submit-warning', 'La durée (secondes) doit être positive.'); return; }

  const fields = {
    image,
    cpu_cores: cpu,
    ram_mb: ram,
    storage_gb: storage,
    duration_seconds: duration,
    profile,
  };
  const order = JSON.stringify(fields);
  if (!pendingSubmission || pendingSubmission.order !== order) {
    pendingSubmission = { order, requestID: newRequestID() };
  }

  submitButton.disabled = true;
  try {
    const response = await authedFetch('/api/v1/my/workloads', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...fields, request_id: pendingSubmission.requestID }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      // A 409 says this request_id was used for another order: the next
      // try must mint a new one, not repeat it.
      if (response.status === 409) pendingSubmission = null;
      warn('tenant-submit-warning', payload.error || `Échec de la soumission (HTTP ${response.status}).`);
      return;
    }
    pendingSubmission = null;
    const status = $('tenant-submit-status');
    status.hidden = false;
    status.textContent = `Workload soumis : ${payload.workload_id} (${payload.state}).`;
    await loadWorkloads();
  } catch (error) {
    warn('tenant-submit-warning', 'La soumission n\'a pas de réponse -- vérifiez votre connexion et réessayez : la même commande ne sera pas créée deux fois.');
  } finally {
    submitButton.disabled = false;
  }
}

// syncPanel is the one place that decides whether this panel exists on
// the page, mirroring operator.js's syncPanel -- but every authenticated
// role satisfies the tenant tier (userauth.RoleSatisfies), so unlike the
// operator panel this one only needs a session to exist, not a specific
// role. It re-checks on every session change rather than caching whether
// one exists, so logging out hides the panel immediately.
function syncPanel() {
  const panel = $('tenant-panel');
  if (!window.openinfraSession.key()) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  loadWorkloads();
}

$('tenant-refresh').addEventListener('click', loadWorkloads);
$('tenant-submit-form').addEventListener('submit', submitWorkload);
window.openinfraSession.onChange(syncPanel);
syncPanel();
})();
