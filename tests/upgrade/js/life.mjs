import { u8aConcat, u8aToHex, stringToU8a } from '@polkadot/util';
import { K, PORT, find, send, state, log, until, height } from './lib.mjs';
import {
  be,
  lp,
  h,
  step,
  usage,
  govern,
  execute,
  schedule,
  scheduleCall,
  nameOf,
  fund,
  DIM,
  signer,
  act,
  id,
  leaseState,
  settle,
  providerName,
  equal,
  free,
  bond,
  round,
} from './actions.mjs';

// The first of the bad rounds of p3 becomes a breach once nobody can dispute the last one any more.
async function breach(api, dimension) {
  const r = state.get().badRounds;
  const closed = (await api.query.networkValidator.rounds(K.p3.address, r[2], dimension)).unwrap().closedAt.toNumber();
  const window = Number(api.consts.networkValidator.disputeWindow);
  await until('the dispute window', async () => (await height(api)) > closed + window, 3000);
  await send(api, K.any, api.tx.providerSlashing.recordBreach(K.p3.address, dimension, r[0]));
}

// What must be on the chain just before a version, beyond what fill.mjs leaves.
export const prepare = {
  async 48(api) {
    await step('before 48: an appeal without a deposit is open', async () => {
      await breach(api, DIM);
      await act(api, 'p3', api.tx.providerSlashing.appealSlash(K.p3.address, DIM));
    });
  },
};

// What people do on the chain at each version. Old records are used, never only read.
export const life = {
  async 39(api) {
    await step('39: a vote on a proposal of version 38 is refused, anyone removes it', async () => {
      const old = state.get().left[38];
      await send(api, K.g2, api.tx.governance.vote(old, true), { expect: 'governance.RuntimeChanged' });
      await send(api, K.any, api.tx.governance.expire(old));
    });
    await step('39: a round opened under 38 closes', async () => {
      const r = state.get().badRounds[1];
      await send(api, K.g1, api.tx.networkValidator.closeRound(K.p2.address, r, 'Compute'));
      equal(
        'its score',
        (await api.query.networkValidator.rounds(K.p2.address, r, 'Compute')).unwrap().status.type,
        'Final',
      );
    });
    await step('39: a provider withdraws its offer and makes a new one, its leases still count', async () => {
      const before = (await api.query.resourceMarket.committed(K.p2.address)).toJSON();
      await act(api, 'p2', api.tx.resourceMarket.removeOffer());
      await act(api, 'p2', api.tx.resourceMarket.announceOffer(16000, 32768, 500, 'docker'));
      await act(api, 'p2', api.tx.resourceMarket.declareOfferAttributes('eu-west', false));
      await act(api, 'p2', api.tx.resourceMarket.declareOfferGpu(2, 'nvidia-t4'));
      equal('committed', (await api.query.resourceMarket.committed(K.p2.address)).toJSON(), before);
    });
    await step('39: the gateway changes its address', async () => {
      await act(api, 'gw', api.tx.gateway.update('gw2.example.test:443', h('transport2')));
    });
    await step('39: a payment', () => settle(api, 'long', false));
  },
  async 40(api) {
    await step('40: a statement that does not name the chain is refused, a new one is paid', async () => {
      const u = await usage(api, 'long', signer(providerName('long')), false);
      const s = u.s;
      const old = u8aConcat(
        stringToU8a('openinfra-metering-v2\0'),
        lp(s.workloadId),
        lp(String(s.leaseId)),
        be(s.sequence, 8),
        be(s.periodStart, 8),
        be(s.periodEnd, 8),
        be(1, 4),
        be(s.cpuCoreSeconds, 8),
        be(0, 8),
        be(0, 8),
        be(0, 8),
        be(0, 8),
        be(0, 8),
        new Uint8Array([0]),
      );
      await send(
        api,
        K.any,
        api.tx.escrow.streamSettle(s.leaseId, { ...s, signature: signer(providerName('long')).sign(old) }),
        { expect: 'escrow.InvalidSignature' },
      );
      await settle(api, 'long', false);
    });
    await step('40: a payment to a provider that changed its key', () => settle(api, 'rotated', false));
    await step('40: the proposal of version 39 goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[39])),
    );
  },
  async 41(api) {
    await step('41: the proposal of version 40 goes and leaves its result', async () => {
      await send(api, K.any, api.tx.governance.expire(state.get().left[40]));
      equal(
        'archived',
        (await api.query.governance.endedProposals.entries()).map(([, v]) => [
          v.unwrap().proposalId.toNumber(),
          v.unwrap().outcome.type,
        ]),
        [[state.get().left[40], 'Outdated']],
      );
    });
    await step('41: a payment', () => settle(api, 'rotated', false));
  },
  async 42(api) {
    await step('42: the availability proofs are gone, the heartbeats stay', async () => {
      equal(
        'query',
        Object.keys(api.query.availability).filter((k) => /proof/i.test(k)),
        [],
      );
      equal('heartbeats', (await api.query.availability.lastHeartbeat.entries()).length, 3);
    });
    await step('42: the proposal of version 41 goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[41] ?? state.get().left[38])),
    );
    await step('42: the lease taken under 38 is paid to its end', async () => {
      await settle(api, 'long', true);
      equal('escrow', (await api.query.escrow.escrows(id('long'))).unwrap().state.type, 'Completed');
      equal('lease', await leaseState(api, 'long'), 'Completed');
    });
    await step('42: the tenant that changed its key stops its lease, then the provider closes the bill', async () => {
      await act(api, 't2', api.tx.lease.requestCompletion(id('rotated')));
      equal('lease', await leaseState(api, 'rotated'), 'Completed');
      await settle(api, 'rotated', true);
      equal('escrow', (await api.query.escrow.escrows(id('rotated'))).unwrap().state.type, 'Completed');
    });
    await step('42: the other leases are stopped, the one never started is cancelled', async () => {
      for (const n of ['long2', 'gpu', 'disputed']) await act(api, 't1', api.tx.lease.requestCompletion(id(n)));
      for (const n of ['replica1', 'replica2']) await act(api, 't2', api.tx.lease.requestCompletion(id(n)));
      await act(api, 't1', api.tx.scheduling.cancelUnstartedLease(id('pending')));
      equal(
        'capacity still committed',
        (await api.query.resourceMarket.committed.entries()).length +
          (await api.query.resourceMarket.committedGpus.entries()).length,
        0,
      );
    });
    await step('42: governance ends the dispute opened under 38', async () => {
      const p = await govern(
        api,
        'the provider is paid 15',
        api.tx.escrow.resolveDispute(id('disputed'), { PayProvider: 15 }),
      );
      await execute(api, p);
      equal('open disputes', (await api.query.escrow.disputes.entries()).length, 0);
    });
    await step('42: governance ends the round dispute opened under 38', async () => {
      const p = await govern(
        api,
        'the round stands',
        api.tx.networkValidator.resolveDispute(K.p2.address, state.get().badRounds[0], DIM, false),
      );
      await execute(api, p);
      equal('open disputes', (await api.query.networkValidator.openDisputes.entries()).length, 0);
    });
    await step('42: the queue, the bucket, the epoch, the network and the gateway are used and closed', async () => {
      await act(api, 't1', api.tx.queueRegistry.updateCommitment(h('queue'), h('c3')));
      equal(
        'queue version',
        (await api.query.queueRegistry.queues(K.t1.address, h('queue'))).unwrap().version.toNumber(),
        3,
      );
      await act(api, 't1', api.tx.queueRegistry.retire(h('queue')));
      await act(
        api,
        't1',
        api.tx.bucketStorage.setManifest(h('bucket'), 3, '0x' + '33'.repeat(16), h('blob3'), [
          K.p2.address,
          K.p3.address,
        ]),
      );
      await act(api, 't1', api.tx.bucketStorage.removeBucket(h('bucket')));
      await act(api, 't1', api.tx.epoch.advance(h('res'), 2, K.t1.address, h('group3')));
      await act(api, 't1', api.tx.epoch.remove(h('res')));
      equal('memberships of ended leases', (await api.query.mesh.memberships.entries()).length, 0);
      const f = await free(api, 'gw');
      await act(api, 'gw', api.tx.gateway.deregister());
      equal('bond given back, less the fee', (await free(api, 'gw')) - f > 90, true);
    });
    await step('42: every held payment is released', async () => {
      const holds = await api.query.escrow.payoutHolds.entries();
      const last = Math.max(
        ...holds.map(([, v]) =>
          Math.max(
            v.unwrap().older.releaseAt.toNumber(),
            v.unwrap().newer.isSome ? v.unwrap().newer.unwrap().releaseAt.toNumber() : 0,
          ),
        ),
      );
      log(`  waiting for block ${last}, now ${await height(api)}`);
      await until('the last hold', async () => (await height(api)) > last, 3000);
      const before = {};
      for (const p of ['p1', 'p2', 'p3']) before[p] = await free(api, p);
      const due = {};
      for (const [k, v] of holds) {
        const e = (await api.query.escrow.escrows(k.args[0])).unwrap();
        const n = nameOf(e.provider.toString());
        const sum =
          v.unwrap().older.amount.toNumber() +
          (v.unwrap().newer.isSome ? v.unwrap().newer.unwrap().amount.toNumber() : 0);
        due[n] = (due[n] ?? 0) + sum;
        await send(api, K.any, api.tx.escrow.releasePayout(k.args[0]));
      }
      const paid = {};
      for (const p of Object.keys(due)) paid[p] = (await free(api, p)) - before[p];
      log(`  due ${JSON.stringify(due)}, paid after the fee ${JSON.stringify(paid)}`);
      equal('holds', (await api.query.escrow.payoutHolds.entries()).length, 0);
    });
    await step('42: the reward of a lease of version 38', async () => {
      await send(api, K.any, api.tx.rewards.settleProviderReward(id('settled')));
    });
    await step('42: three bad rounds of version 38 cost the provider its penalty', async () => {
      const r = state.get().badRounds;
      const from =
        (await api.query.networkValidator.rounds(K.p3.address, r[2], DIM)).unwrap().closedAt.toNumber() + 600;
      await until('the dispute window', async () => (await height(api)) >= from, 3000);
      await send(api, K.any, api.tx.providerSlashing.recordBreach(K.p3.address, DIM, r[0]));
      await act(api, 'p3', api.tx.providerSlashing.appealSlash(K.p3.address, DIM));
      const was = await bond(api, 'p3');
      const p = await govern(
        api,
        'the appeal fails',
        api.tx.providerSlashing.resolveSlashAppeal(K.p3.address, DIM, false),
      );
      await execute(api, p);
      equal('penalty', was - (await bond(api, 'p3')), 150);
    });
    await step('42: an old round is cleared', async () => {
      await send(api, K.any, api.tx.networkValidator.clearRound(K.p3.address, state.get().badRounds[0], DIM));
    });
    await step('42: a new lease is taken, started, paid and stopped', async () => {
      await schedule(api, K.t1, 'new');
      const n = providerName('new');
      await act(api, n, api.tx.lease.activateLease(id('new')));
      await act(api, n, api.tx.scheduling.confirmDeployedByProvider(id('new')));
      await fund(api, K.t1, 'new', 500);
      await settle(api, 'new', false);
      await settle(api, 'new', true);
      equal('lease', await leaseState(api, 'new'), 'Completed');
    });
    // A cancelled lease stays Created: its end is the block of the cancellation.
    const now = await height(api);
    equal(
      'leases still open',
      (await api.query.lease.leases.entries())
        .map(([k, v]) => [k.args[0], v.unwrap()])
        .filter(([, l]) => ['Created', 'Active', 'Disputed'].includes(l.state.type) && l.end.toNumber() > now)
        .map(([i, l]) => `${i} ${l.state.type}`)
        .sort(),
      ['77 Created', '78 Active'],
    );
  },
  async 43(api) {
    const nv = api.tx.networkValidator;
    const status = async () => (await api.query.networkValidator.validators(K.any.address)).unwrap().status.type;
    const carried = async () => (await api.query.networkValidator.carriedSuspensions.entries()).length;
    await step('43: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[42] ?? state.get().left[38])),
    );
    await step('43: governance suspends a new validator', async () => {
      await send(api, K.any, nv.registerValidator(1000));
      await execute(api, await govern(api, 'the validator is suspended', nv.suspend(K.any.address)));
      equal('its status', await status(), 'Suspended');
    });
    await step('43: it leaves, its suspension stays', async () => {
      await send(api, K.any, nv.requestExit());
      equal('its status', await status(), 'Exiting');
      equal('suspensions kept', await carried(), 1);
    });
    await step('43: governance ends the suspension', async () => {
      await execute(api, await govern(api, 'the suspension ends', nv.reinstate(K.any.address)));
      equal('its status', await status(), 'Exiting');
      equal('suspensions kept', await carried(), 0);
    });
  },
  async 45(api) {
    const nv = api.tx.networkValidator;
    const ended = async (lease) => {
      const end = await api.query.lease.leaseEnds(lease);
      return end.isSome ? end.unwrap().reason.type : null;
    };
    const stakes = async () =>
      Promise.all(
        [K.g1, K.g2, K.g3, K.g4].map(async (g) =>
          (await api.query.networkValidator.validators(g.address)).unwrap().stake.toNumber(),
        ),
      );
    const lost = (was, now) => was.map((stake, i) => stake - now[i]);
    const slash = api.consts.networkValidator.slashAmount?.toNumber() ?? 250;
    await step('45: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[44] ?? state.get().left[42] ?? state.get().left[38])),
    );
    await step('45: a lease that ended before has no reason, the others say why', async () => {
      equal('ended under an older version', await ended(id('settled')), null);
      await act(api, 't1', api.tx.lease.requestCompletion(id('long2')));
      equal('stopped by its tenant', await ended(id('long2')), 'TenantStopped');
      await settle(api, 'long', true);
      equal('closed by its provider', await ended(id('long')), 'ProviderClosed');
      await act(api, 't1', api.tx.scheduling.cancelUnstartedLease(id('pending')));
      equal('cancelled', await ended(id('pending')), 'CancelledBeforeStart');
      await act(api, 't1', api.tx.lease.disputeLease(78, h('why')));
      await execute(api, await govern(api, 'the lease dispute ends', api.tx.lease.resolveLeaseDispute(78)));
      equal('ruled', await ended(78), 'GovernanceRuling');
    });
    await step('45: a lease that never started is closed by its tenant', async () => {
      const { start, end } = (await api.query.lease.leases(77)).unwrap();
      if ((await height(api)) - start.toNumber() < 4000)
        await send(api, K.any, api.tx.lease.closeUnstartedLease(77), { expect: 'lease.UnstartedTimeoutNotElapsed' });
      await act(api, 't1', api.tx.lease.closeUnstartedLease(77));
      equal('its state', await leaseState(api, 77), 'Created');
      equal('it ends now', (await api.query.lease.leases(77)).unwrap().end.toNumber() < end.toNumber(), true);
      equal('its reason', await ended(77), 'CancelledBeforeStart');
      await act(api, 'p1', api.tx.lease.activateLease(77), { expect: 'lease.LeaseEnded' });
    });
    await step('45: a round disputed under an older version is ruled without a score', async () => {
      const r = state.get().badRounds[0];
      const counted = (await api.query.networkValidator.roundSubmitters(K.p2.address, r, DIM)).length;
      const was = await stakes();
      await execute(api, await govern(api, 'the old round falls', nv.resolveDispute(K.p2.address, r, DIM, true, null)));
      const paid = lost(was, await stakes());
      log(`  ${counted} counted, slashed ${paid}`);
      equal('slashed', paid.filter((x) => x > 0).length, counted);
    });
    await step('45: a round with a silent seat', async () => {
      const r = await until(
        'room in the round',
        async () => {
          const b = await height(api);
          return b % 100 < 70 ? Math.floor(b / 100) : null;
        },
        400,
      );
      const scores = [9000, 8600, 3000];
      await Promise.all(
        [K.g1, K.g2, K.g3].map((g, i) =>
          send(api, g, nv.submitEvidence(K.p3.address, r, 'Compute', scores[i], 10, h(`45${r}${i}`))),
        ),
      );
      await until('the round to be closable', async () => (await round(api)) >= r + 2, 900);
      await send(api, K.g1, nv.closeRound(K.p3.address, r, 'Compute'));
      const closed = (await api.query.networkValidator.rounds(K.p3.address, r, 'Compute')).unwrap();
      const four = [...scores, closed.previousScoreBps.toNumber()].sort((a, b) => a - b);
      log(`  the four seats: ${four}`);
      equal('its score', closed.scoreBps.toNumber(), Math.floor((four[1] + four[2]) / 2));
      state.put({ round45: r });
    });
    await step('45: its ruling costs only the one far from the score', async () => {
      const r = state.get().round45;
      await send(api, K.p3, nv.disputeRound(K.p3.address, r, 'Compute'));
      const was = await stakes();
      await execute(
        api,
        await govern(api, 'the score is 8800', nv.resolveDispute(K.p3.address, r, 'Compute', true, 8800)),
      );
      const paid = lost(was, await stakes());
      log(`  slashed ${paid}, the runtime says ${slash}`);
      equal('slashed', paid.map((x) => x > 0), [false, false, true, false]);
    });
  },
  async 46(api) {
    const nv = api.tx.networkValidator;
    const rule = async (what, provider, round, dimension, corrected) => {
      const q = api.query.networkValidator;
      const score = async () => (await api.query.reputation.reputationVectors(provider)).toJSON();
      const newest = (await q.latestClosedRound(provider, dimension)).toString() === String(round);
      const was = JSON.stringify(await score());
      const res = await execute(
        api,
        await govern(api, what, nv.resolveDispute(provider, round, dimension, true, corrected)),
      );
      const settled = find(res, 'networkValidator', 'DisputeResolved').data;
      log(`  newest ${newest}, before ${was}, after ${JSON.stringify(await score())}`);
      equal('the score in force', settled.effectiveScoreBps.toNumber() === corrected, newest);
    };
    await step('46: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[45] ?? state.get().left[38])),
    );
    await step('46: a dispute opened before sets the score', () =>
      rule('the old round falls', K.p2.address, state.get().badRounds[0], DIM, 8800),
    );
  },
  async 47(api) {
    const paid = (res) => find(res, 'transactionPayment', 'TransactionFeePaid').data.actualFee.toNumber();
    await step('47: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[46] ?? state.get().left[38])),
    );
    await step('47: an order pays for the providers it read, and its bound is what it needs at signing', async () => {
      const listed = (await api.query.scheduling.schedulableProviders()).length;
      const tx = scheduleCall(api, 'priced', { delivery: [h('a'), h('b')].map((x) => x + '00'.repeat(96)) });
      const res = await send(api, K.t1, tx);
      const bound = find(res, 'balances', 'Withdraw').data.amount.toNumber();
      log(`  ${listed} providers listed: ${paid(res)} paid of ${bound} withdrawn`);
      equal('the bound', bound > 200 && bound <= 211, true);
      equal('the price', paid(res), 8 + Math.round(listed / 5));
      const lease = find(res, 'scheduling', 'WorkloadScheduled').data.leaseId;
      const cancelled = await send(api, K.t1, api.tx.scheduling.cancelUnstartedLease(lease));
      equal('its cancel', paid(cancelled), 6);
    });
  },
  async 48(api) {
    const slashing = api.tx.providerSlashing;
    const reserved = async (name) => (await api.query.system.account(K[name].address)).data.reserved.toNumber();
    const reject = async (dimension) =>
      execute(api, await govern(api, 'the appeal fails', slashing.resolveSlashAppeal(K.p3.address, dimension, false)));
    await step('48: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[47] ?? state.get().left[38])),
    );
    await step('48: an appeal opened before is ruled, with no deposit to lose', async () => {
      const [stake, free0] = [await bond(api, 'p3'), await free(api, 'p3')];
      await send(api, K.any, slashing.executeSlash(K.p3.address, DIM), {
        expect: 'providerSlashing.UnexpectedSlashState',
      });
      await reject(DIM);
      equal('penalty', stake - (await bond(api, 'p3')), 150);
      equal('its free balance', await free(api, 'p3'), free0);
    });
    await step('48: an appeal holds 100, burned when it fails', async () => {
      await breach(api, 'Reliability');
      const was = await reserved('p3');
      await act(api, 'p3', slashing.appealSlash(K.p3.address, 'Reliability'));
      equal('held', (await reserved('p3')) - was, 100);
      const stake = await bond(api, 'p3');
      await reject('Reliability');
      equal('penalty', stake - (await bond(api, 'p3')), 150);
      equal('reserved less', was - (await reserved('p3')), 150);
      equal('deposits left', (await api.query.providerSlashing.appealDeposits.entries()).length, 0);
    });
    await step('48: an offer below what is reserved keeps its provider in the list', async () => {
      const who = providerName('long2');
      const address = K[who].address;
      const listed = async () =>
        (await api.query.scheduling.schedulableProviders()).some((id) => id.eq(address));
      const offer = (await api.query.resourceMarket.offers(address)).unwrap();
      equal('listed', await listed(), true);
      await act(api, who, api.tx.resourceMarket.announceOffer(1, 1, 1, 'docker'));
      equal('listed with a small offer', await listed(), true);
      await act(api, who, api.tx.resourceMarket.announceOffer(offer.cpu, offer.ram, offer.storage, 'docker'));
    });
    await step('48: a new bond counts from now on, a lease has a price', async () => {
      const last = async () => (await api.query.providerSlashing.lastSlashedRound.entries()).length;
      const marks = await last();
      await send(api, K.any, api.tx.providerRegistry.registerProvider(K.any.publicKey));
      await send(api, K.any, api.tx.providerRegistry.bondStake(1000));
      equal('dimensions marked', (await last()) - marks, 5);
      const res = await send(api, K.t1, api.tx.lease.createLease(79, K.p1.address, h('small3'), 200000));
      const fee = find(res, 'transactionPayment', 'TransactionFeePaid').data.actualFee.toNumber();
      log(`  a lease costs ${fee}`);
      await act(api, 't1', api.tx.lease.closeUnstartedLease(79));
    });
  },
  // The four validators must run a node of this version (run.sh swap) before the upgrade.
  async 49(api) {
    const node = async (index, method, params = []) => {
      const answer = await fetch(`http://127.0.0.1:${PORT + index}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      }).then((r) => r.json());
      if (answer.error) throw new Error(`${method} on node ${index}: ${answer.error.message}`);
      return answer.result;
    };
    const listOnNode = async (index) => (await node(index, 'grandpa_roundState')).setId;
    const listOnChain = async () => (await api.query.grandpa.currentSetId()).toNumber();
    await step('49: the proposal of the version before goes', () =>
      send(api, K.any, api.tx.governance.expire(state.get().left[48] ?? state.get().left[38])),
    );
    await step('49: no penalty is opened without a bond', () =>
      send(api, K.any, api.tx.providerSlashing.recordBreach(K.t1.address, DIM, 0), {
        expect: 'providerSlashing.NoBond',
      }),
    );
    await step('49: governance names the operators of the authorities', async () => {
      const [aura, grandpa] = [await api.query.aura.authorities(), await api.query.grandpa.authorities()];
      const number = await listOnNode(0);
      equal('the number of the first list', number, 0);
      const places = ['g1', 'g2', 'g3', 'g4'].map((g, i) => [K[g].address, aura[i].toHex(), grandpa[i][0].toHex()]);
      await execute(api, await govern(api, 'the operators', api.tx.authorities.adopt(places, number)));
      equal('places', (await api.query.authorities.places()).length, 4);
    });
    await step('49: an operator replaces its keys, and every node follows', async () => {
      const made = await node(1, 'author_rotateKeysWithOwner', [u8aToHex(K.g2.publicKey)]);
      const cut = (hex, size) => [`0x${hex.slice(2, 2 + size * 2)}`, `0x${hex.slice(2 + size * 2)}`];
      const [keys, proofs] = [cut(made.keys, 32), cut(made.proof, 64)];
      await send(api, K.g2, api.tx.authorities.replaceKeys(...keys, ...proofs));
      for (const i of [0, 1, 2, 3]) await until(`list 1 on node ${i}`, async () => (await listOnNode(i)) === 1);
      equal('the number on chain', await listOnChain(), 1);
      equal('the new voter', (await api.query.grandpa.authorities())[1][0].toHex(), keys[1]);
      const target = (await height(api)) + 5;
      const finalized = async () => {
        const head = await api.rpc.chain.getFinalizedHead();
        return (await api.rpc.chain.getHeader(head)).number.toNumber();
      };
      await until('five blocks finalized with the new list', async () => (await finalized()) >= target);
    });
  },
  async 50(api) {
    const deposits = async () => (await api.query.queueRegistry.queueDeposits.entries()).length;
    const queues = api.tx.queueRegistry;
    const free = async () => (await api.query.system.account(K.t1.address)).data.free.toBigInt();
    const record = async (name) => api.query.queueRegistry.queues(K.t1.address, h(name));
    await step('50: a new queue holds 10 units', async () => {
      const before = await deposits();
      await send(api, K.t1, queues.register(h('queue 50'), h('c50')));
      equal('deposits', await deposits(), before + 1);
      equal('deposit', Number(api.consts.queueRegistry.queueDeposit), 10);
    });
    await step('50: only a retired queue is removed, and its 10 units come back', async () => {
      await send(api, K.t1, queues.remove(h('queue 50')), { expect: 'queueRegistry.NotRetired' });
      await send(api, K.t1, queues.retire(h('queue 50')));
      const before = await free();
      await send(api, K.t1, queues.remove(h('queue 50')));
      equal('deposits', await deposits(), 0);
      equal('the record', (await record('queue 50')).isNone, true);
      if ((await free()) > before + 10n) throw new Error('more than the deposit came back');
    });
    await step('50: a queue from before the deposits is removed, and returns nothing', async () => {
      if (!(await record('queue')).unwrap().retired.isTrue) await send(api, K.t1, queues.retire(h('queue')));
      const before = await free();
      await send(api, K.t1, queues.remove(h('queue')));
      equal('the record', (await record('queue')).isNone, true);
      if ((await free()) > before) throw new Error('units came back for a queue that held none');
    });
    await step('50: a name that comes back starts above every removed version', async () => {
      const highest = (await api.query.queueRegistry.highestRemovedVersion()).toNumber();
      await send(api, K.t1, queues.register(h('queue'), h('c51')));
      equal('version', (await record('queue')).unwrap().version.toNumber(), highest + 1);
    });
  },
};
