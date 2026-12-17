/** Shannon entropy in bits per character. Random-looking strings score high, words score low. */
export function shannonEntropy(value: string): number {
  if (!value) {
    return 0;
  }

  const counts = new Map<string, number>();

  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  let entropy = 0;

  for (const count of counts.values()) {
    const p = count / value.length;

    entropy -= p * Math.log2(p);
  }

  return entropy;
}
