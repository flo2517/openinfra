// Stage C0 page logic (ADR-063 §4-§5): read-only finalized-head status.
// Renders with textContent only (ADR-063 §7). Signs nothing.
import { describeStatus } from './src/chain-status.js';
import { startFinalizedHeadWatch } from './src/light-client.js';

const statusElement = document.getElementById('status');

function render(status) {
  statusElement.textContent = status.text;
  statusElement.dataset.state = status.state;
}

async function main() {
  // The release supplies the chain spec next to the page. Absent config is
  // reported plainly, never as an empty success.
  let chainSpec;
  try {
    const response = await fetch('./chain-spec.json', { cache: 'no-store' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    chainSpec = await response.text();
  } catch (error) {
    render({ state: 'error', text: 'Spécification de chaîne introuvable (' + error.message + '). La console ne peut pas lire le réseau.' });
    return;
  }

  let last = null;
  const tick = () => render(describeStatus(last, Date.now()));
  startFinalizedHeadWatch({
    chainSpec,
    onHead: (head) => {
      last = head;
      tick();
    },
    onError: (message) => render({ state: 'error', text: 'Erreur du client léger : ' + message }),
  });
  tick();
  setInterval(tick, 5_000);
}

main();
