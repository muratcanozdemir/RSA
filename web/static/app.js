const $ = (id) => document.getElementById(id);
const worker = new Worker("worker.js", { type: "module" });
const pending = new Map();
let nextId = 0;

worker.onmessage = ({ data }) => {
  const { resolve, reject } = pending.get(data.id);
  pending.delete(data.id);
  if ("error" in data) reject(new Error(data.error));
  else resolve(data.value);
};
worker.onerror = () => status("The WebAssembly module failed to load. Reload the page.", true);

function call(fn, ...args) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, fn, args });
  });
}

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

function status(text, bad = false) {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
}

function show(id, text, tone) {
  const el = $(id);
  el.textContent = text;
  el.dataset.tone = tone ?? "";
}

let key = null;
let last = null;

// Run one action with its button disabled, reporting any error in the status line.
function action(button, work, busy) {
  $(button).addEventListener("click", async () => {
    $(button).disabled = true;
    status(busy);
    try {
      await work();
      status("");
    } catch (error) {
      status(error.message, true);
    } finally {
      $(button).disabled = false;
    }
  });
}

action("generate", async () => {
  const [n, e, d] = await call("keygen", Number($("bits").value));
  key = { n, e, d };
  last = null;
  for (const part of ["n", "e", "d"]) show(part, key[part]);
  for (const id of ["textbook-1", "textbook-2", "oaep-1", "oaep-2"]) show(id, "Not encrypted yet");
  for (const id of ["textbook-verdict", "oaep-verdict", "decrypted", "forged"]) show(id, "");
  $("decrypt").disabled = $("tamper").disabled = true;
  $("encrypt").disabled = $("forge").disabled = false;
}, "Searching for two primes");

action("encrypt", async () => {
  const { n, e } = key;
  const msg = $("message").value;
  const t1 = await call("textbook_encrypt", n, e, msg);
  const t2 = await call("textbook_encrypt", n, e, msg);
  const o1 = await call("oaep_encrypt", n, e, msg);
  const o2 = await call("oaep_encrypt", n, e, msg);
  last = { textbook: t1, oaep: o1, length: new TextEncoder().encode(msg).length };
  show("textbook-1", t1);
  show("textbook-2", t2);
  show("oaep-1", hex(o1));
  show("oaep-2", hex(o2));
  show("textbook-verdict", t1 === t2 ? "Identical, so an observer learns you repeated yourself" : "Different", "bad");
  show("oaep-verdict", hex(o1) === hex(o2) ? "Identical" : "Different, because each run draws a fresh seed", "ok");
  show("decrypted", "");
  $("decrypt").disabled = $("tamper").disabled = false;
}, "Encrypting");

action("decrypt", async () => {
  const plain = await call("textbook_decrypt", key.n, key.d, last.length, last.textbook);
  const padded = await call("oaep_decrypt", key.n, key.d, last.oaep);
  show("decrypted", `Textbook: ${plain}\nOAEP: ${padded}`, "ok");
}, "Decrypting");

action("tamper", async () => {
  const flipped = last.oaep.slice();
  flipped[flipped.length - 1] ^= 1;
  try {
    show("decrypted", `Accepted: ${await call("oaep_decrypt", key.n, key.d, flipped)}`, "bad");
  } catch (error) {
    show("decrypted", `One bit flipped, OAEP refused it: ${error.message}`, "ok");
  }
}, "Flipping a bit");

action("forge", async () => {
  const { n, e, d } = key;
  const [a, b] = [$("m1").value.trim(), $("m2").value.trim()];
  if (!/^\d+$/.test(a) || !/^\d+$/.test(b)) throw new Error("Both messages must be whole numbers");
  const sa = await call("sign", n, d, a);
  const sb = await call("sign", n, d, b);
  // no private key from here on
  const m = String((BigInt(a) * BigInt(b)) % BigInt(n));
  const s = String((BigInt(sa) * BigInt(sb)) % BigInt(n));
  const valid = await call("verify", n, e, m, s);
  show("forged", `${valid ? "The forgery verifies, and the signer never saw" : "Rejected for"} ${m}\nForged signature: ${s}\nSignature of ${a}: ${sa}\nSignature of ${b}: ${sb}`, valid ? "bad" : "ok");
}, "Signing");
