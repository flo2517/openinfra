// The life of the chain at its first version: one record of every kind the upgrades must carry over.
import { connect, K, send, state, log, until, height } from './lib.mjs';
import {
  h,
  step,
  usage,
  govern,
  execute,
  rotate,
  REQ,
  schedule,
  nameOf,
  providerOf,
  deploy,
  fund,
  round,
  DIM,
  evidence,
} from './actions.mjs';

async function fill(api) {
  await step('fund the accounts', async () => {
    const from = K.sudo;
    let nonce = (await api.rpc.system.accountNextIndex(from.address)).toNumber();
    const who = Object.keys(K).filter((n) => n !== 'sudo' && n !== 'p1b' && n !== 't2b');
    for (const n of who)
      await api.tx.balances.transferKeepAlive(K[n].address, 50000).signAndSend(from, { nonce: nonce++, era: 64 });
    await until(
      'the transfers',
      async () => (await api.query.system.account(K[who.at(-1)].address)).data.free.toNumber() > 0,
    );
  });
  await step('validators register', () =>
    Promise.all([K.g1, K.g2, K.g3, K.g4].map((g) => send(api, g, api.tx.networkValidator.registerValidator(1000)))),
  );
  await step('providers register and bond', () =>
    Promise.all(
      [K.p1, K.p2, K.p3].map(async (p, i) => {
        await send(api, p, api.tx.providerRegistry.registerProvider(p.publicKey));
        await send(api, p, api.tx.providerRegistry.bondStake(1000 + i));
        await send(api, p, api.tx.providerRegistry.setEncryptionKey(new Uint8Array(1216).fill(i + 1)));
      }),
    ),
  );
  await step('governance verifies the providers and turns on-chain placement on', async () => {
    const ids = [];
    for (const p of [K.p1, K.p2, K.p3])
      ids.push(await govern(api, 'a provider is verified', api.tx.providerRegistry.setStatus(p.address, 'Verified')));
    ids.push(await govern(api, 'on-chain placement', api.tx.scheduling.setOnChainScheduling(true)));
    for (const id of ids) await execute(api, id);
    await Promise.all(
      [K.p1, K.p2, K.p3].map(async (p) => {
        await send(api, p, api.tx.providerRegistry.activate());
        await send(api, p, api.tx.resourceMarket.announceOffer(16000, 32768, 500, 'docker'));
        await send(api, p, api.tx.resourceMarket.declareOfferAttributes('eu-west', false));
        if (p === K.p2) await send(api, p, api.tx.resourceMarket.declareOfferGpu(2, 'nvidia-t4'));
      }),
    );
    await Promise.all([K.p1, K.p2, K.p3].map((p) => send(api, p, api.tx.availability.submitHeartbeat())));
  });
  await step('a gateway, a queue, a bucket and an epoch', () =>
    Promise.all([
      send(api, K.gw, api.tx.gateway.register('gw.example.test:443', h('transport'))),
      (async () => {
        await send(api, K.t1, api.tx.queueRegistry.register(h('queue'), h('c1')));
        await send(api, K.t1, api.tx.queueRegistry.updateCommitment(h('queue'), h('c2')));
        await send(
          api,
          K.t1,
          api.tx.bucketStorage.setManifest(h('bucket'), 1, '0x' + '11'.repeat(16), h('blob1'), [
            K.p1.address,
            K.p2.address,
          ]),
        );
        await send(
          api,
          K.t1,
          api.tx.bucketStorage.setManifest(h('bucket'), 2, '0x' + '22'.repeat(16), h('blob2'), [
            K.p1.address,
            K.p3.address,
          ]),
        );
        await send(api, K.t1, api.tx.epoch.create(h('res'), K.t1.address, h('group')));
        await send(api, K.t1, api.tx.epoch.advance(h('res'), 1, K.t1.address, h('group2')));
      })(),
    ]),
  );
  await step('leases', async () => {
    const env = ['0x' + 'ab'.repeat(128)];
    await schedule(api, K.t1, 'long', { delivery: env }); // paid and stopped after the last upgrade
    await schedule(api, K.t1, 'long2', { delivery: env }); // same network
    await schedule(api, K.t1, 'disputed');
    await schedule(api, K.t1, 'settled');
    await schedule(api, K.t1, 'gpu', { gpu: 1 });
    await schedule(api, K.t1, 'pending'); // never started, cancelled later
    await schedule(api, K.t2, 'rotated');
    await step('leases with a chosen number', async () => {
      await send(api, K.t1, api.tx.lease.createLease(77, K.p1.address, h('small'), 200000)); // stays Created
      await send(api, K.t1, api.tx.lease.createLease(78, K.p1.address, h('small2'), 200000));
      await send(api, K.p1, api.tx.lease.activateLease(78));
    });
    await step('a replica group', async () => {
      const g = await send(
        api,
        K.t2,
        api.tx.scheduling.scheduleReplicaGroup(
          h('grp'),
          [h('r1'), h('r2')],
          [[env[0]], [env[0]]],
          1,
          REQ,
          { requiredZone: '', minReputationBps: 0, requiresVm: false },
          200000,
          2,
        ),
      );
      for (const e of g.events.filter((e) => e.method === 'WorkloadScheduled')) {
        const n = 'replica' + (e.data.workloadIdHash.toHex() === h('r1') ? 1 : 2);
        state.put({
          leases: { ...state.get().leases, [n]: e.data.leaseId.toString() },
          providers: { ...state.get().providers, [n]: e.data.provider.toString() },
        });
      }
    });
    log(
      '  ',
      JSON.stringify(Object.fromEntries(Object.entries(state.get().providers).map(([n, a]) => [n, nameOf(a)]))),
    );
    for (const n of ['long', 'long2', 'disputed', 'settled', 'gpu', 'rotated', 'replica1', 'replica2'])
      await step(`deploy ${n}`, () => deploy(api, n));
  });
  await step('escrows', async () => {
    await fund(api, K.t1, 'long', 9000);
    await fund(api, K.t1, 'disputed', 3000);
    await fund(api, K.t1, 'settled', 3000);
    await fund(api, K.t2, 'rotated', 8000);
  });
  await step('a private network of two leases', async () => {
    for (const [n, k] of [
      ['long', 5],
      ['long2', 6],
    ]) {
      await send(api, K.t1, api.tx.mesh.joinNetwork(state.get().leases[n], h('net')));
      await send(api, providerOf(n), api.tx.mesh.publishMeshKey(state.get().leases[n], '0x' + `0${k}`.repeat(32)));
    }
  });
  await step('first payments', async () => {
    for (const n of ['long', 'disputed', 'rotated']) {
      const u = await usage(api, n, providerOf(n), false);
      await send(api, u.by, u.tx);
    }
    const u = await usage(api, 'settled', providerOf('settled'), true);
    await send(api, u.by, u.tx);
    await send(api, K.t1, api.tx.escrow.disputeEscrow(state.get().leases.disputed, h('reason')));
  });
  await step('a provider and a tenant change their key', async () => {
    await rotate(api, K.p1, K.p1b);
    await rotate(api, K.t2, K.t2b);
  });
  await step('availability proofs', async () => {
    // Gone since version 42.
    if (!api.tx.availability.submitProof) return;
    const at = await height(api);
    for (const p of [K.p1, K.p2])
      await send(
        api,
        K.g1,
        api.tx.availability.submitProof(p.address, 1, at, 95, 100, h('proof'), '0x' + 'cd'.repeat(64)),
      );
  });
  await step('three bad rounds of one provider in two dimensions, one disputed round of another', async () => {
    const rounds = state.get().badRounds ?? [];
    for (let i = 0; i < 3; i++) {
      const r =
        rounds[i] ??
        (await until(
          'room in the round',
          async () => {
            const b = await height(api);
            return b % 100 < 80 && Math.floor(b / 100) > (rounds.at(-1) ?? -1) ? Math.floor(b / 100) : null;
          },
          400,
        ));
      rounds[i] = r;
      state.put({ badRounds: rounds });
      await evidence(api, K.p3, r, DIM, 1000);
      await evidence(api, K.p3, r, 'Reliability', 1000);
      if (i === 0) await evidence(api, K.p2, r, DIM, 6000);
      if (i === 1) await evidence(api, K.p2, r, 'Compute', 7000);
    }
    await until('the last round to end', async () => (await round(api)) > rounds[2], 400);
    for (const [p, r] of [...rounds.map((r) => [K.p3, r]), [K.p2, rounds[0]]])
      if ((await api.query.networkValidator.rounds(p.address, r, DIM)).isNone)
        await send(api, K.g1, api.tx.networkValidator.closeRound(p.address, r, DIM));
    for (const r of rounds)
      if ((await api.query.networkValidator.rounds(K.p3.address, r, 'Reliability')).isNone)
        await send(api, K.g1, api.tx.networkValidator.closeRound(K.p3.address, r, 'Reliability'));
    await send(api, K.p2, api.tx.networkValidator.disputeRound(K.p2.address, rounds[0], DIM));
    // p2's Compute round stays open: it is closed under the next version.
  });
}

const api = await connect();
try {
  await fill(api);
  log('FILLED');
  process.exit(0);
} catch (e) {
  log('FAIL', e.message);
  process.exit(1);
}
