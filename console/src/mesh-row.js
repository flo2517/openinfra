// The cells of one row of the private network table. Only a coherent row (status ok with a
// membership) shows the record's figures; an incoherent or absent row shows none (CR17).
import { visibleText } from './visible-text.js';

export function meshRowCells(member) {
  const m = member.membership;
  const show = member.status === 'ok' && m;
  const statusLabel = member.status === 'ok' ? 'occupé' : member.status === 'absent' ? 'absent de la chaîne' : 'incohérent (non affiché)';
  return [
    String(member.slot),
    String(member.leaseId),
    statusLabel,
    show ? visibleText(m.consumer) : '',
    show ? (m.wgPublicKey ? visibleText(m.wgPublicKey) : 'pas encore publiée') : '',
    show ? m.deposit.toString() : '',
  ];
}
