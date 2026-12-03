// Conformance vectors for pkg/crypto/mnjubjub: Midnight's own runtime computes Poseidon (transientHash), JubJub scalar
// multiplication, JubJub Schnorr signatures and degradeToTransient, so the Go port can be checked against it.
//
//   npm ci && npm run vectors      (writes ../vectors.json; see ../../README.md)
//
// Every number is a hex string (no 0x). Points are affine {x, y}.

import { randomBytes } from 'node:crypto';
import { writeFileSync, readFileSync } from 'node:fs';
import * as rt from '@midnight-ntwrk/compact-runtime';

const out = process.argv[2];
const count = Number(process.argv[3] ?? 200);
if (!out) throw new Error('usage: gen-vectors.mjs <out.json> [count]');

const P = rt.MAX_FIELD + 1n; // BLS12-381 scalar field = JubJub base field
const R = rt.JUBJUB_SCALAR_MODULUS;
const rand = (bytes) => BigInt('0x' + randomBytes(bytes).toString('hex'));
const field = () => rand(40) % P;
const scalar = () => rand(40) % R;
const h = (x) => x.toString(16);
const pt = (p) => ({ x: h(p.x), y: h(p.y) });
const vecType = (n) => new rt.CompactTypeVector(n, rt.CompactTypeField);
const edge = [0n, 1n, 2n, P - 1n, P - 2n, 1n << 64n, (1n << 254n) % P];

// 1. Poseidon (transientHash over a vector of n fields), n = 0..12.
const poseidon = [];
for (let n = 0; n <= 12; n++) {
  const reps = n === 0 ? 1 : Math.max(4, Math.floor(count / 12));
  for (let i = 0; i < reps; i++) {
    const input = Array.from({ length: n }, (_, j) => (i === 0 ? edge[j % edge.length] : field()));
    poseidon.push({ input: input.map(h), output: h(rt.transientHash(vecType(n), input)) });
  }
}

// 2. Generator multiples and arbitrary-point multiples.
const generator = pt(rt.ecMulGenerator(1n));
const genMul = [1n, 2n, 3n, R - 1n, ...Array.from({ length: count / 4 }, scalar)].map((k) => ({ k: h(k), p: pt(rt.ecMulGenerator(k)) }));
const pointMul = Array.from({ length: count / 4 }, () => {
  const base = rt.ecMulGenerator(scalar());
  const k = rand(40) % P; // a Field multiplier, as ecMul takes in a circuit
  return { base: pt(base), k: h(k), p: pt(rt.ecMul(base, k)) };
});

// 3. Schnorr: signatures made by Midnight's signer, message lengths 1..4, plus tampered copies (expect false).
const schnorr = [];
for (let i = 0; i < count; i++) {
  const n = 1 + (i % 4);
  const sk = rt.jubjubSampleScalar();
  const pk = rt.jubjubSchnorrVerifyingKey(sk);
  const msg = Array.from({ length: n }, field);
  const sig = rt.jubjubSchnorrSign(vecType(n), msg, sk);
  // The challenge, recomputed the way the signer and the circuit do: Poseidon(R.x, R.y, pk.x, pk.y, msg...) mod r.
  const c = rt.transientHash(vecType(4 + n), [sig.announcement.x, sig.announcement.y, pk.x, pk.y, ...msg]) % R;
  const base = { sk: h(sk), pk: pt(pk), msg: msg.map(h), announcement: pt(sig.announcement), response: h(sig.response), challenge: h(c) };
  if (!rt.jubjubSchnorrVerify(vecType(n), msg, pk, sig)) throw new Error('runtime rejected its own signature');
  schnorr.push({ ...base, valid: true });
  if (i % 4 === 0) {
    const bad = [
      { ...base, response: h((sig.response + 1n) % R) },
      { ...base, msg: [h((msg[0] + 1n) % P), ...msg.slice(1).map(h)] },
      { ...base, pk: pt(rt.ecMulGenerator(scalar())) },
    ];
    for (const b of bad) schnorr.push({ ...b, valid: false, challenge: undefined });
  }
}

// 4. degradeToTransient: a 32-byte persistentHash digest to the field element Compact derives from it.
const degrade = Array.from({ length: count / 4 }, (_, i) => {
  const d = i === 0 ? new Uint8Array(32).fill(0xff) : i === 1 ? new Uint8Array(32) : new Uint8Array(randomBytes(32));
  return { digest: Buffer.from(d).toString('hex'), field: h(rt.degradeToTransient(d)) };
});

const pkg = JSON.parse(readFileSync(new URL('./node_modules/@midnight-ntwrk/compact-runtime/package.json', import.meta.url)));
writeFileSync(out, JSON.stringify({ source: `@midnight-ntwrk/compact-runtime ${pkg.version}`, fieldModulus: h(P), scalarModulus: h(R), generator, poseidon, genMul, pointMul, schnorr, degrade }, null, 1) + '\n');
console.log(`wrote ${out}: ${poseidon.length} poseidon, ${genMul.length + pointMul.length} ec, ${schnorr.length} schnorr, ${degrade.length} degrade (runtime ${pkg.version})`);
