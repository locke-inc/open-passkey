/** Find one definite-length CBOR item's end without re-encoding signed bytes. */
export function cborItemEnd(data: Uint8Array, offset = 0, depth = 0): number {
  if (depth > 64 || offset >= data.length) throw new Error("invalid CBOR item");
  const initial = data[offset++];
  const major = initial >> 5;
  const additional = initial & 31;
  let length = additional;
  if (additional >= 24) {
    if (additional > 27) throw new Error("indefinite or reserved CBOR item");
    const width = 1 << (additional - 24);
    if (offset + width > data.length) throw new Error("truncated CBOR item");
    let value = 0n;
    for (let i = 0; i < width; i++) value = (value << 8n) | BigInt(data[offset++]);
    // Integer/simple values have no payload; even a 64-bit integer is bounded here.
    if (major === 0 || major === 1 || major === 7) return offset;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("oversized CBOR item");
    length = Number(value);
  }
  if (major === 0 || major === 1 || major === 7) return offset;
  if (major === 2 || major === 3) {
    if (length > data.length - offset) throw new Error("truncated CBOR string");
    return offset + length;
  }
  if (major === 6) return cborItemEnd(data, offset, depth + 1);
  const count = major === 5 ? length * 2 : length;
  if (count > data.length - offset) throw new Error("truncated CBOR container");
  for (let i = 0; i < count; i++) offset = cborItemEnd(data, offset, depth + 1);
  return offset;
}
