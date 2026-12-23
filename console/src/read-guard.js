// Numbers the reads of one page view. Each submit takes a number; only the newest read may
// write to the page, so an older answer (or an older error) is dropped (CR13, CR17).
export function createReadGuard() {
  let latest = 0;
  return {
    begin() {
      latest += 1;
      return latest;
    },
    isLatest(seq) {
      return seq === latest;
    },
  };
}
