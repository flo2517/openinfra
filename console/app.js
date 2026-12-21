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
import { checkRuntime } from './src/verified-runtime.js';

const statusElement = document.getElementById('status');
const bodyElement = document.getElementById('catalogue-body');
const catalogueStatus = document.getElementById('catalogue-status');
const CATALOGUE_REFRESH_MS = 60_000;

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
      new TextDecoder().decode(entry.offer.zone) || '(non déclaré)',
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

async function main() {
  if (!NETWORK_CONFIGURED) {
    document.getElementById('network-notice').hidden = false;
    renderStatus({ state: 'error', text: 'Aucun réseau configuré : la console ne se connecte à rien.' });
    catalogueStatus.textContent = 'Catalogue indisponible sans réseau configuré.';
    document.getElementById('lease-status').textContent = 'Détail de bail indisponible sans réseau configuré.';
    document.querySelector('#lease-form button').disabled = true;
    return;
  }
  let chainSpec;
  try {
    const response = await fetch('./chain-spec.json', { cache: 'no-store' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    chainSpec = await response.text();
  } catch (error) {
    renderStatus({ state: 'error', text: 'Spécification de chaîne introuvable (' + error.message + '). La console ne peut pas lire le réseau.' });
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
  const catalogueGate = { verified: false };

  const connection = connectChain({
    chainSpec,
    onLog: ({ level, target, message }) => note(`smoldot[${level}] ${target}: ${message}`),
    onError: (message) => {
      note('error: ' + message);
      renderStatus({ state: 'error', text: 'Erreur du client léger : ' + message });
    },
    onNotification: (message) => {
      if (message.method !== 'chain_finalizedHead') return;
      const head = parseFinalizedHeader(message.params && message.params.result);
      if (!head) return;
      last = { number: head.number, seenAtMs: Date.now() };
      tick();
    },
  });

  const refreshCatalogue = async () => {
    try {
      const result = await listProviders((method, params) => connection.request(method, params), RESOURCE_MARKET_BOUNDS);
      renderCatalogue(result);
    } catch (error) {
      note('catalogue: ' + error.message);
      catalogueStatus.textContent = 'Lecture du catalogue impossible : ' + error.message;
    }
  };

  wireLeaseDetail(connection, () => last);

  // ADR-063 §5: no amount, count or lease field is shown unless the chain's runtime
  // is one the decoders were checked against. Otherwise the page says so and reads nothing.
  const gateRpc = (method, params) => connection.request(method, params);
  checkRuntime(gateRpc)
    .then((runtime) => {
      catalogueGate.verified = runtime.verified;
      if (!runtime.verified) {
        catalogueStatus.textContent = `Runtime non vérifié (spec_version ${runtime.specVersion}) : aucun chiffre affiché.`;
        document.getElementById('lease-status').textContent = `Runtime non vérifié (spec_version ${runtime.specVersion}) : aucun bail affiché.`;
        document.querySelector('#lease-form button').disabled = true;
        return;
      }
      refreshCatalogue();
    })
    .catch((error) => {
      catalogueStatus.textContent = 'Version du runtime inconnue : ' + error.message;
      document.querySelector('#lease-form button').disabled = true;
    });

  connection
    .request('chain_subscribeFinalizedHeads', [])
    .then(() => undefined)
    .catch((error) => renderStatus({ state: 'error', text: 'Abonnement aux têtes refusé : ' + error.message }));

  refreshTimer = setInterval(() => {
    if (catalogueGate.verified) refreshCatalogue();
  }, CATALOGUE_REFRESH_MS);
  tick();
  setInterval(tick, 5_000);
  window.addEventListener('pagehide', () => {
    clearInterval(refreshTimer);
    connection.stop();
  });
}

// Lease detail (ADR-063 §5): reads Lease::Leases through the light client and shows
// the blocks left against the finalized head. Everything is textContent.
function wireLeaseDetail(connection, lastHead) {
  const form = document.getElementById('lease-form');
  const status = document.getElementById('lease-status');
  const detail = document.getElementById('lease-detail');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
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
      const lease = await readLease((method, params) => connection.request(method, params), leaseId);
      if (!lease) {
        status.textContent = 'Aucun bail avec cet identifiant.';
        detail.hidden = true;
        return;
      }
      const head = lastHead();
      document.getElementById('lease-provider').textContent = lease.provider;
      document.getElementById('lease-consumer').textContent = lease.consumer;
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
      status.textContent = 'Lecture du bail impossible : ' + error.message;
      detail.hidden = true;
    }
  });
}

// Deploy preview: validates the form, encodes the call with the SDK's browser encoder,
// and shows what would be signed. Nothing is signed or stored here (ADR-063 §2).
function wireDeployPreview() {
  const form = document.getElementById('deploy-form');
  form.addEventListener('submit', (event) => {
    event.preventDefault();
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
wireDeployPreview();

main();
