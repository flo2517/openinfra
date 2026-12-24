// Stage C0 page (ADR-063 §4-§5): read-only finalized-head status and the provider
// catalogue, both from the in-browser light client. Renders with textContent only
// (ADR-063 §7). Signs nothing.
import { describeStatus, parseFinalizedHeader } from './src/chain-status.js';
import { connectChain } from './src/light-client.js';
import { listProviders } from './src/catalogue.js';
import { RESOURCE_MARKET_BOUNDS } from './src/bounds.js';
import { NETWORK_CONFIGURED } from './src/network-config.js';
import { encodeScheduleWorkload } from '@openinfra/tenant-sdk/browser';
import { preview } from './src/deploy-preview.js';
import { readLease, remainingBlocks } from './src/lease.js';
import { visibleText } from './src/visible-text.js';
import { pinFinalized, withHash } from './src/finalized-rpc.js';
import { readNetwork } from './src/mesh.js';
import { readBucket } from './src/bucket.js';
import { readQueue, queueIdHashOf } from './src/queue.js';
import { accountBytes, readProviderAccount } from './src/provider-account.js';
import { readProviderLeases } from './src/provider-leases.js';
import { gpuLabel } from './src/gpu-label.js';
import { createReadGuard } from './src/read-guard.js';
import { readGovernance, finalizedNumber, clearsGovernance } from './src/governance.js';
import { meshRowCells } from './src/mesh-row.js';
import { checkRuntime } from './src/verified-runtime.js';
import { createRuntimeGate } from './src/runtime-gate.js';

const statusElement = document.getElementById('status');
const bodyElement = document.getElementById('catalogue-body');
const catalogueStatus = document.getElementById('catalogue-status');
const CATALOGUE_REFRESH_MS = 60_000;
const RUNTIME_RECHECK_MS = 30_000;
const ACTION_BUTTONS = () => [document.querySelector('#lease-form button'), document.querySelector('#deploy-form button'), document.querySelector('#mesh-form button'), document.querySelector('#bucket-form button'), document.querySelector('#queue-form button'), document.querySelector('#provider-form button')];

function renderStatus(status) {
  statusElement.textContent = status.text;
  statusElement.dataset.state = status.state;
}

function renderCatalogue(result) {
  bodyElement.replaceChildren();
  for (const entry of result.providers) {
    const row = document.createElement('tr');
    const cells = [
      entry.accountId,
      String(entry.offer.cpu),
      entry.offer.ram.toString(),
      entry.offer.storage.toString(),
      entry.available ? `${entry.available.cpu} CPU / ${entry.available.ram} RAM / ${entry.available.storage} stockage` : 'incohérent',
      visibleText(new TextDecoder().decode(entry.offer.zone)) || '(non déclaré)',
      gpuLabel(entry.offer),
    ];
    for (const value of cells) {
      const cell = document.createElement('td');
      cell.textContent = value;
      row.append(cell);
    }
    bodyElement.append(row);
  }
  catalogueStatus.textContent = result.providers.length === 0
    ? 'Aucune offre finalisée trouvée.'
    : `${result.providers.length} offre(s), lues depuis le client léger.` + (result.truncated ? ' Liste tronquée : limite de pages atteinte.' : '');
}

// Removes every figure the page shows from chain data, when the gate closes.
function clearFigures() {
  bodyElement.textContent = '';
  const detail = document.getElementById('lease-detail');
  detail.hidden = true;
  for (const id of ['lease-provider', 'lease-consumer', 'lease-start', 'lease-end', 'lease-state', 'lease-remaining']) {
    document.getElementById(id).textContent = '';
  }
  const summary = document.getElementById('deploy-summary');
  summary.hidden = true;
  summary.textContent = '';
  document.getElementById('deploy-call').textContent = '';
  document.getElementById('deploy-errors').hidden = true;
  // CR16: the private network view is a chain figure too; it is cleared with the rest.
  document.getElementById('mesh-body').replaceChildren();
  // A read still in flight when the gate closes must not leave its view blank without a reason.
  document.getElementById('mesh-status').textContent = 'Runtime non vérifié : aucun réseau lu.';
  // CR16: the bucket pointer view, the same rule.
  const bucketDetail = document.getElementById('bucket-detail');
  bucketDetail.hidden = true;
  for (const dd of bucketDetail.querySelectorAll('dd')) dd.textContent = '';
  document.getElementById('bucket-status').textContent = 'Runtime non vérifié : aucun pointeur lu.';
  // CR16: the queue record view, the same rule.
  const queueDetail = document.getElementById('queue-detail');
  queueDetail.hidden = true;
  for (const dd of queueDetail.querySelectorAll('dd')) dd.textContent = '';
  document.getElementById('queue-status').textContent = 'Runtime non vérifié : aucune file lue.';
}

async function main() {
  if (!NETWORK_CONFIGURED) {
    document.getElementById('network-notice').hidden = false;
    renderStatus({ state: 'error', text: 'Aucun réseau configuré : la console ne se connecte à rien.' });
    catalogueStatus.textContent = 'Catalogue indisponible sans réseau configuré.';
    document.getElementById('lease-status').textContent = 'Détail de bail indisponible sans réseau configuré.';
    for (const button of ACTION_BUTTONS()) button.disabled = true;
    return;
  }
  let chainSpec;
  try {
    const response = await fetch('./chain-spec.json', { cache: 'no-store' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    chainSpec = await response.text();
  } catch (error) {
    renderStatus({ state: 'error', text: 'Spécification de chaîne introuvable (' + visibleText(error.message) + '). La console ne peut pas lire le réseau.' });
    return;
  }

  // Diagnostics for the live check: the last smoldot logs and errors, kept in memory only.
  const diagnostics = [];
  const note = (line) => {
    diagnostics.push(line);
    if (diagnostics.length > 200) diagnostics.shift();
  };
  window.openinfraDiagnostics = diagnostics;

  let last = null;
  const tick = () => renderStatus(describeStatus(last, Date.now()));
  let refreshTimer = null;

  const connection = connectChain({
    chainSpec,
    onLog: ({ level, target, message }) => note(`smoldot[${level}] ${target}: ${message}`),
    onError: (message) => {
      // CR15b: the light client's own error text is shown escaped too.
      note('error: ' + visibleText(message));
      renderStatus({ state: 'error', text: 'Erreur du client léger : ' + visibleText(message) });
    },
    onNotification: (message) => {
      if (message.method !== 'chain_finalizedHead') return;
      const head = parseFinalizedHeader(message.params && message.params.result);
      if (!head) return;
      last = { number: head.number, seenAtMs: Date.now() };
      tick();
      checkGate();
    },
  });

  const refreshCatalogue = async () => {
    if (!gate.allowed()) return;
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      // CR14: the version is read at the same pinned block as the figures.
      const runtime = await checkRuntime(rpc);
      if (!runtime.verified || !gate.allowed()) return;
      const result = await listProviders(rpc, RESOURCE_MARKET_BOUNDS);
      // CR10: the gate may have closed while the reads were in flight.
      if (!gate.allowed()) return;
      renderCatalogue(result);
    } catch (error) {
      note('catalogue: ' + visibleText(error.message));
      catalogueStatus.textContent = 'Lecture du catalogue impossible : ' + visibleText(error.message);
    }
  };

  // ADR-063 §5: no amount, count, lease or preview is shown unless the chain's runtime
  // is one the decoders were checked against. The gate follows the runtime while the
  // page is open (see src/runtime-gate.js).
  const gateRpc = (method, params) => connection.request(method, params);
  const gate = createRuntimeGate({
    onAllowedChange: (ok) => {
      for (const button of ACTION_BUTTONS()) button.disabled = !ok;
    },
    onCleared: () => clearFigures(),
  });
  wireLeaseDetail(connection, () => last, gate);
  wireMeshView(connection, gate);
  wireBucketView(connection, gate);
  wireQueueView(connection, gate);
  wireProviderView(connection, gate);
  const governance = wireGovernanceView(connection);
  wireDeployPreview(gate);

  // CR13: each check gets a number; an answer older than the last one applied is dropped,
  // so a slow "verified" for an old head cannot reopen the gate after "not verified".
  let checkSeq = 0;
  let appliedSeq = 0;
  const checkGate = async () => {
    const seq = ++checkSeq;
    try {
      const runtime = await checkRuntime(await pinFinalized(gateRpc));
      if (seq < appliedSeq) return;
      appliedSeq = seq;
      gate.update(runtime);
      // CR22: the governance page is outside the gate; rows read on spec 41 go once the chain moves on.
      if (clearsGovernance(runtime.specVersion)) governance.clear();
      if (!runtime.verified) {
        catalogueStatus.textContent = `Runtime non vérifié (spec_version ${runtime.specVersion}) : aucun chiffre affiché.`;
        document.getElementById('lease-status').textContent = `Runtime non vérifié (spec_version ${runtime.specVersion}) : aucun bail affiché.`;
      } else if (catalogueStatus.textContent.startsWith('Runtime non vérifié')) {
        refreshCatalogue();
      }
    } catch (error) {
      if (seq < appliedSeq) return;
      appliedSeq = seq;
      gate.update(null);
      governance.clear();
      catalogueStatus.textContent = 'Version du runtime inconnue : ' + visibleText(error.message);
    }
  };
  checkGate().then(() => {
    if (gate.allowed()) refreshCatalogue();
  });
  const recheckTimer = setInterval(checkGate, RUNTIME_RECHECK_MS);

  connection
    .request('chain_subscribeFinalizedHeads', [])
    .then(() => undefined)
    .catch((error) => renderStatus({ state: 'error', text: 'Abonnement aux têtes refusé : ' + visibleText(error.message) }));

  refreshTimer = setInterval(() => {
    if (gate.allowed()) refreshCatalogue();
  }, CATALOGUE_REFRESH_MS);
  tick();
  setInterval(tick, 5_000);
  window.addEventListener('pagehide', () => {
    clearInterval(refreshTimer);
    clearInterval(recheckTimer);
    connection.stop();
  });
}

// Lease detail (ADR-063 §5): reads Lease::Leases through the light client and shows
// the blocks left against the finalized head. Everything is textContent.
function wireLeaseDetail(connection, lastHead, gate) {
  const form = document.getElementById('lease-form');
  const status = document.getElementById('lease-status');
  const detail = document.getElementById('lease-detail');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!gate.allowed()) {
      status.textContent = 'Runtime non vérifié : aucun bail lu.';
      detail.hidden = true;
      return;
    }
    let leaseId;
    try {
      leaseId = BigInt(new FormData(form).get('leaseId'));
    } catch {
      status.textContent = 'Identifiant de bail invalide.';
      detail.hidden = true;
      return;
    }
    status.textContent = 'Lecture en cours…';
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      // CR14b: the version is read at the same pinned block as the lease.
      const runtime = await checkRuntime(rpc);
      if (!runtime.verified || !gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun bail lu.';
        detail.hidden = true;
        return;
      }
      const lease = await readLease(rpc, leaseId);
      // CR10: a read that returns after the gate closed is not shown.
      if (!gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun bail lu.';
        detail.hidden = true;
        return;
      }
      if (!lease) {
        status.textContent = 'Aucun bail avec cet identifiant.';
        detail.hidden = true;
        return;
      }
      const head = lastHead();
      document.getElementById('lease-provider').textContent = visibleText(lease.provider);
      document.getElementById('lease-consumer').textContent = visibleText(lease.consumer);
      document.getElementById('lease-start').textContent = String(lease.start);
      document.getElementById('lease-end').textContent = String(lease.end);
      document.getElementById('lease-state').textContent = lease.state;
      const remaining = remainingBlocks(lease, head ? head.number : null);
      document.getElementById('lease-remaining').textContent = remaining === null
        ? 'inconnu : aucune tête finalisée reçue'
        : `${remaining} (mesuré sur la tête finalisée #${head.number}, source : client léger)`;
      detail.hidden = false;
      status.textContent = 'Bail lu depuis le client léger.';
    } catch (error) {
      status.textContent = 'Lecture du bail impossible : ' + visibleText(error.message);
      detail.hidden = true;
    }
  });
}

// wireMeshView reads one tenant's private network: its slots and each lease's
// membership (ADR-065). Read-only: nothing is signed. Figures come from the block the
// page pins, and nothing is shown after the gate closes. Everything is textContent.
function wireMeshView(connection, gate) {
  const form = document.getElementById('mesh-form');
  const status = document.getElementById('mesh-status');
  const body = document.getElementById('mesh-body');
  const guard = createReadGuard();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const mine = guard.begin();
    body.replaceChildren();
    if (!gate.allowed()) {
      status.textContent = 'Runtime non vérifié : aucun réseau lu.';
      return;
    }
    let tenant;
    let tag;
    try {
      const data = new FormData(form);
      tenant = hexBytes(data.get('tenant'));
      tag = hexBytes(data.get('tag'));
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Saisie invalide : ' + visibleText(error.message);
      return;
    }
    status.textContent = 'Lecture en cours…';
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      if (!guard.isLatest(mine)) return;
      const runtime = await checkRuntime(rpc);
      if (!guard.isLatest(mine)) return;
      if (!runtime.verified || !gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun réseau lu.';
        return;
      }
      const network = await readNetwork(rpc, tenant, tag);
      if (!guard.isLatest(mine)) return;
      if (!gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun réseau lu.';
        return;
      }
      if (network.empty) {
        status.textContent = 'Aucun réseau pour ce compte et cette étiquette.';
        return;
      }
      status.textContent = `${network.slots.length} créneau(x), ${network.members.length} bail(s) occupant un créneau. Lu au bloc finalisé.`;
      for (const member of network.members) appendMeshRow(body, member);
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Lecture du réseau impossible : ' + visibleText(error.message);
    }
  });
}

function appendMeshRow(body, member) {
  const row = document.createElement('tr');
  for (const value of meshRowCells(member)) {
    const cell = document.createElement('td');
    cell.textContent = value;
    row.append(cell);
  }
  body.append(row);
}

// hexBytes reads a hex string of exactly 32 bytes (0x optional), or throws.
function hexBytes(value) {
  const text = String(value ?? '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new Error('32 octets en hexadécimal attendus');
  return Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
}

// wireBucketView reads one bucket pointer: where a manifest is held and by whom
// (ADR-066). Read-only, at the finalized block, gated, textContent only. A record
// that does not decode is reported as an unknown shape, never shown in part.
function wireBucketView(connection, gate) {
  const form = document.getElementById('bucket-form');
  const status = document.getElementById('bucket-status');
  const detail = document.getElementById('bucket-detail');
  const guard = createReadGuard();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const mine = guard.begin();
    detail.hidden = true;
    if (!gate.allowed()) {
      status.textContent = 'Runtime non vérifié : aucun pointeur lu.';
      return;
    }
    let owner;
    let bucket;
    try {
      const data = new FormData(form);
      owner = hexBytes(data.get('owner'));
      bucket = hexBytes(data.get('bucket'));
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Saisie invalide : ' + visibleText(error.message);
      return;
    }
    status.textContent = 'Lecture en cours…';
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      if (!guard.isLatest(mine)) return;
      const runtime = await checkRuntime(rpc);
      if (!guard.isLatest(mine)) return;
      if (!runtime.verified || !gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun pointeur lu.';
        return;
      }
      const pointer = await readBucket(rpc, owner, bucket);
      if (!guard.isLatest(mine)) return;
      if (!gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun pointeur lu.';
        return;
      }
      if (!pointer) {
        status.textContent = 'Aucun pointeur pour ce bucket.';
        return;
      }
      document.getElementById('bucket-sequence').textContent = pointer.sequence.toString();
      document.getElementById('bucket-manifest').textContent = visibleText(pointer.manifestId);
      document.getElementById('bucket-blob').textContent = visibleText(pointer.blobId);
      document.getElementById('bucket-holders').textContent = pointer.holders.map(visibleText).join(', ') || '(aucun)';
      document.getElementById('bucket-updated').textContent = String(pointer.updatedAt);
      document.getElementById('bucket-deposit').textContent = pointer.deposit.toString();
      detail.hidden = false;
      status.textContent = 'Pointeur lu au bloc finalisé.';
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Forme de donnée inconnue ou lecture impossible : ' + visibleText(error.message);
    }
  });
}

// wireProviderView reads one provider account: its bond, reputation vector and
// reward points, at one finalized block. Read-only, gated, textContent only. A
// record that does not decode is never shown in part.
function wireProviderView(connection, gate) {
  const form = document.getElementById('provider-form');
  const status = document.getElementById('provider-status');
  const detail = document.getElementById('provider-detail');
  const guard = createReadGuard();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const mine = guard.begin();
    detail.hidden = true;
    if (!gate.allowed()) {
      status.textContent = 'Runtime non vérifié : aucun fournisseur lu.';
      return;
    }
    let account;
    try {
      account = accountBytes(new FormData(form).get('account'));
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Saisie invalide : ' + visibleText(error.message);
      return;
    }
    status.textContent = 'Lecture en cours…';
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      if (!guard.isLatest(mine)) return;
      const runtime = await checkRuntime(rpc);
      if (!guard.isLatest(mine)) return;
      if (!runtime.verified || !gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun fournisseur lu.';
        return;
      }
      const view = await readProviderAccount(rpc, account);
      if (!guard.isLatest(mine)) return;
      if (!gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucun fournisseur lu.';
        return;
      }
      const put = (id, value) => { document.getElementById(id).textContent = value; };
      put('provider-stake', view.bond ? view.bond.stake.toString() : '(aucune caution)');
      put('provider-bond-status', view.bond ? (view.bond.status === 'active' ? 'active' : 'en sortie') : '—');
      put('provider-bond-available', view.bond && view.bond.availableAt !== null ? String(view.bond.availableAt) : '—');
      const rep = view.reputation;
      put('provider-rep-compute', rep ? String(rep.compute) : '(aucune encore)');
      put('provider-rep-storage', rep ? String(rep.storage) : '(aucune encore)');
      put('provider-rep-network', rep ? String(rep.network) : '(aucune encore)');
      put('provider-rep-availability', rep ? String(rep.availability) : '(aucune encore)');
      put('provider-rep-reliability', rep ? String(rep.reliability) : '(aucune encore)');
      put('provider-rep-global', rep ? String(rep.global) : '(aucune encore)');
      put('provider-rewards', view.rewards === null ? '(aucun encore)' : view.rewards.toString());
      await fillProviderLeases(rpc, account, guard, mine);
      if (!guard.isLatest(mine)) return;
      detail.hidden = false;
      status.textContent = 'Fournisseur lu au bloc finalisé.';
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Forme de donnée inconnue ou lecture impossible : ' + visibleText(error.message);
    }
  });
}

// fillProviderLeases lists the leases the provider hosts. A failure is shown in its own
// status line and never hides the account record above it. Rows are built with textContent.
async function fillProviderLeases(rpc, account, guard, mine) {
  const body = document.getElementById('provider-leases');
  const leasesStatus = document.getElementById('provider-leases-status');
  body.replaceChildren();
  leasesStatus.textContent = 'Lecture des baux…';
  try {
    const hosted = await readProviderLeases(rpc, account);
    if (!guard.isLatest(mine)) return;
    for (const lease of hosted.leases) {
      const row = document.createElement('tr');
      for (const value of [lease.id.toString(), visibleText(lease.consumer), lease.state, String(lease.start), String(lease.end)]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.appendChild(cell);
      }
      body.appendChild(row);
    }
    leasesStatus.textContent = hosted.leases.length === 0
      ? `Aucun bail hébergé (${hosted.scanned} baux lus au bloc finalisé).`
      : `${hosted.leases.length} bail(s) hébergé(s) sur ${hosted.scanned} lus, au bloc finalisé.`;
  } catch (error) {
    if (!guard.isLatest(mine)) return;
    leasesStatus.textContent = 'Baux non lus : ' + visibleText(error.message);
  }
}

// wireQueueView reads one queue record: the commitment an owner published, its
// version and whether it is retired (ADR-060). Read-only, at the finalized block,
// gated, textContent only. A record that does not decode is never shown in part.
function wireQueueView(connection, gate) {
  const form = document.getElementById('queue-form');
  const status = document.getElementById('queue-status');
  const detail = document.getElementById('queue-detail');
  const guard = createReadGuard();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const mine = guard.begin();
    detail.hidden = true;
    if (!gate.allowed()) {
      status.textContent = 'Runtime non vérifié : aucune file lue.';
      return;
    }
    let owner;
    let queue;
    try {
      const data = new FormData(form);
      owner = hexBytes(data.get('owner'));
      queue = hexBytes(data.get('queue'));
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Saisie invalide : ' + visibleText(error.message);
      return;
    }
    status.textContent = 'Lecture en cours…';
    try {
      const rpc = await pinFinalized((method, params) => connection.request(method, params));
      if (!guard.isLatest(mine)) return;
      const runtime = await checkRuntime(rpc);
      if (!guard.isLatest(mine)) return;
      if (!runtime.verified || !gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucune file lue.';
        return;
      }
      // The field is the raw queue id given to tenantctl; the page derives the hash the chain keys on.
      const record = await readQueue(rpc, owner, queueIdHashOf(owner, queue));
      if (!guard.isLatest(mine)) return;
      if (!gate.allowed()) {
        status.textContent = 'Runtime non vérifié : aucune file lue.';
        return;
      }
      if (!record) {
        status.textContent = 'Aucune file pour ce propriétaire et cet identifiant.';
        return;
      }
      document.getElementById('queue-commitment').textContent = visibleText(record.commitment);
      document.getElementById('queue-version').textContent = String(record.version);
      document.getElementById('queue-retired').textContent = record.retired ? 'oui' : 'non';
      detail.hidden = false;
      status.textContent = 'File lue au bloc finalisé.';
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Forme de donnée inconnue ou lecture impossible : ' + visibleText(error.message);
    }
  });
}

// wireGovernanceView shows the live and the ended proposals of pallet Governance, read at
// the finalized block. Spec 41 only: any other runtime says the history is not available,
// and nothing is read from it. Read-only, textContent only (ADR-063).
const GOVERNANCE_STAGE = {
  timelocked: 'en attente (délai)',
  executable: 'exécutable',
  closed: 'close (expirée)',
  outdated: 'périmée (avant la mise à jour)',
  'voting-or-closed': 'en vote ou close (durée du vote non lue)',
};
const GOVERNANCE_OUTCOME = {
  executed: 'exécutée',
  failed: 'échouée',
  expired: 'expirée',
  outdated: 'périmée',
};

function governanceRow(cells) {
  const tr = document.createElement('tr');
  for (const cell of cells) {
    const td = document.createElement('td');
    td.textContent = String(cell);
    tr.appendChild(td);
  }
  return tr;
}

function wireGovernanceView(connection) {
  const form = document.getElementById('governance-form');
  const status = document.getElementById('governance-status');
  const liveBody = document.getElementById('governance-live');
  const endedBody = document.getElementById('governance-ended');
  const endedTotal = document.getElementById('governance-ended-total');
  const guard = createReadGuard();
  form.querySelector('button').disabled = false;
  const clear = () => {
    liveBody.replaceChildren();
    endedBody.replaceChildren();
    endedTotal.textContent = '';
  };
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const mine = guard.begin();
    clear();
    status.textContent = 'Lecture en cours…';
    try {
      // One finalized hash for the whole page: the block number and every read describe it.
      const request = (method, params) => connection.request(method, params);
      const hash = await request('chain_getFinalizedHead', []);
      if (typeof hash !== 'string' || !/^0x[0-9a-f]{64}$/.test(hash)) throw new Error('hash finalisé invalide');
      const rpc = (method, params) => request(method, withHash(method, params, hash));
      const block = await finalizedNumber(request, hash);
      if (!guard.isLatest(mine)) return;
      const history = await readGovernance(rpc, block);
      if (!guard.isLatest(mine)) return;
      if (history.status === 'unavailable') {
        status.textContent = `Historique de gouvernance non disponible : ce runtime (spec_version ${visibleText(String(history.specVersion))}) ne porte pas ce pallet. Il n’est lu que sur le spec 41.`;
        return;
      }
      for (const p of history.live) {
        liveBody.appendChild(governanceRow([
          p.id,
          GOVERNANCE_STAGE[p.stage] ?? p.stage,
          p.votes.length,
          visibleText(p.proposer),
          visibleText(p.call),
          p.createdAt,
          p.approved ? p.executableAt : '—',
          p.approved ? p.expiresAt : '—',
        ]));
      }
      for (const e of history.ended) {
        endedBody.appendChild(governanceRow([
          e.proposalId,
          GOVERNANCE_OUTCOME[e.outcome] ?? e.outcome,
          visibleText(e.error) || '—',
          e.asRoot ? 'oui' : 'non',
          e.approvals,
          e.rejections,
          e.endedAt,
        ]));
      }
      endedTotal.textContent = `Propositions closes au total : ${history.endedTotal}` +
        (history.truncated ? ' (liste tronquée : trop de propositions à lire)' : '');
      status.textContent = `Lu au bloc finalisé ${block}. Les erreurs de module sont données en indices (pallet, erreur), faute de métadonnées.`;
    } catch (error) {
      if (!guard.isLatest(mine)) return;
      status.textContent = 'Forme de donnée inconnue ou lecture impossible : ' + visibleText(error.message);
    }
  });
  return {
    clear: () => {
      const hadRows = liveBody.childElementCount + endedBody.childElementCount > 0;
      guard.begin();
      clear();
      if (hadRows) status.textContent = 'Lecture effacée : le runtime a changé. Relancer la lecture (spec 41 seulement).';
    },
  };
}

// Deploy preview: validates the form, encodes the call with the SDK's browser encoder,
// and shows what would be signed. Nothing is signed or stored here (ADR-063 §2).
function wireDeployPreview(gate) {
  const form = document.getElementById('deploy-form');
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (!gate.allowed()) {
      document.getElementById('deploy-errors').hidden = false;
      document.getElementById('deploy-errors').textContent = 'Runtime non vérifié : aucun aperçu préparé.';
      return;
    }
    const data = new FormData(form);
    const raw = {
      specHashHex: data.get('specHashHex'),
      cpuMillicores: data.get('cpuMillicores'),
      ramMB: data.get('ramMB'),
      storageGB: data.get('storageGB'),
      durationBlocks: data.get('durationBlocks'),
      zone: data.get('zone'),
      minReputationBps: data.get('minReputationBps'),
      requiresVM: data.get('requiresVM') === 'on',
      locators: [],
      profile: 0,
    };
    const errors = document.getElementById('deploy-errors');
    const summary = document.getElementById('deploy-summary');
    const callElement = document.getElementById('deploy-call');
    const result = preview(raw, encodeScheduleWorkload);
    if (!result.ok) {
      errors.hidden = false;
      errors.textContent = result.errors.join(' ; ');
      summary.hidden = true;
      callElement.textContent = '';
      return;
    }
    errors.hidden = true;
    summary.hidden = false;
    summary.textContent = result.summary.join('\n');
    callElement.textContent = result.callHex;
  });
}
main();
