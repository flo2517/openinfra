// pinFinalized reads the finalized block hash once and returns an rpc(method, params)
// that adds it to every state read (CR4). Reads taken this way all describe the
// same block: the page's "finalized" words and its lease measure then hold, and one
// block author cannot show a state that never finalizes. Unknown methods throw.

const HASH = /^0x[0-9a-f]{64}$/;

export async function pinFinalized(request) {
  const hash = await request('chain_getFinalizedHead', []);
  if (typeof hash !== 'string' || !HASH.test(hash)) throw new Error('hash finalisé invalide');
  return (method, params) => request(method, withHash(method, params, hash));
}

// withHash appends the block hash where the legacy state RPC takes it.
export function withHash(method, params, hash) {
  const list = Array.isArray(params) ? params : [];
  switch (method) {
    case 'state_getStorage':
      if (list.length !== 1) throw new Error('state_getStorage attend une clé');
      return [list[0], hash];
    case 'state_getKeysPaged':
      if (list.length !== 3) throw new Error('state_getKeysPaged attend préfixe, nombre et clé de départ');
      return [list[0], list[1], list[2], hash];
    case 'state_getRuntimeVersion':
      if (list.length !== 0) throw new Error('state_getRuntimeVersion ne prend pas de paramètre');
      return [hash];
    default:
      throw new Error(`lecture non prise en charge à un bloc fixe : ${method}`);
  }
}
