import { connect, log } from './lib.mjs';
import { life } from './life.mjs';
import { spec } from './actions.mjs';
import { money, report } from './check.mjs';
const api = await connect();
const v = spec(api);
try {
  await life[v](api);
  const m = await money(api, (await api.rpc.chain.getBlockHash()).toHex());
  report('money', m.bad);
  log(`DONE at ${v}`);
  process.exit(0);
} catch (e) {
  log('FAIL', e.message);
  process.exit(1);
}
