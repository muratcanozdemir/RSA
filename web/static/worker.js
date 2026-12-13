// All RSA work runs here so a slow key search never freezes the page.
import init, * as rsa from "./pkg/rsa_demo_web.js";

const ready = init();

onmessage = async ({ data: { id, fn, args } }) => {
  try {
    await ready;
    postMessage({ id, value: rsa[fn](...args) });
  } catch (error) {
    postMessage({ id, error: String(error.message ?? error) });
  }
};
