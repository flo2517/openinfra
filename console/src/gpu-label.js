// gpuLabel says what GPUs an offer declares (ADR-054, ADR-063 §5): the count, and
// the class the provider wrote. Zero GPUs reads as "aucun". The class is chain text,
// so it goes through visibleText like the zone.
import { visibleText } from './visible-text.js';

const decoder = new TextDecoder();

export function gpuLabel(offer) {
  if (offer.gpuCount === 0) return 'aucun';
  const gpuClass = decoder.decode(offer.gpuClass);
  return `${offer.gpuCount} GPU` + (gpuClass ? ` (${visibleText(gpuClass)})` : '');
}
