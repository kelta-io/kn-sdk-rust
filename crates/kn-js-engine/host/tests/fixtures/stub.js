// The conformance stub as a bundle: a fixture for the engine's tests (kn-dev spec p4/11 → The
// conformance stub). It behaves like kn-extension-stub.wasm (../../../../kn-extension/stub), keyed
// on the written record's `name`, with two differences that are JavaScript's: `clock` has
// milliseconds (a Date has no more), and there is `net`, which calls `fetch` and rejects with the
// thrown error's name (`ReferenceError`: there is no `fetch`).

const name = (write) => (write.after ?? write.before)?.name;
const reject = (message) => ({ reject: [{ message }] });
const conflict = { code: "STUB_CONFLICT", message: "The stub has a conflict" };
// A read error's name as the WIT case: `notDeclared` → `not-declared`.
const kebab = (camel) => camel.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`);
const deep = (n) => deep(n + 1) + 1;

export function beforeSave(write) {
  switch (name(write)) {
    case "change":
      return { change: { note: "set by the stub" } };
    case "reject":
      return {
        reject: [{ field: "name", code: "STUB_REJECTED", message: "The stub rejects this record" }],
      };
    case "conflict":
      return { conflict };
    case "loop":
      for (;;) {}
    case "bomb": {
      const held = [];
      for (;;) held.push(new Array(65536).fill(1));
    }
    case "deep":
      return reject(String(deep(0)));
    case "trap":
      throw new Error("stub panic");
    case "bad-verdict":
      return { reject: [{ field: "no_such_field", message: "At a field the collection lacks" }] };
    case "read":
      try {
        return reject(`found ${kn.records.find(write.after.code, "", 10).length}`);
      } catch (error) {
        return reject(kebab(error.name));
      }
    case "clock":
      return { change: { note: new Date().toISOString() } };
    case "log":
      kn.log("debug", "stub debug");
      kn.log("info", "stub info");
      kn.log("warn", "stub warn");
      kn.log("error", "stub error");
      return { allow: true };
    case "net":
      try {
        fetch("http://127.0.0.1:9/");
        return reject("fetched");
      } catch (error) {
        return reject(error.name);
      }
    default:
      return undefined;
  }
}

export function beforeDelete(write) {
  switch (name(write)) {
    case "keep":
      return { reject: [{ code: "STUB_KEPT", message: "The stub keeps this record" }] };
    case "conflict":
      return { conflict };
    case "trap":
      throw new Error("stub panic");
    default:
      return { allow: true };
  }
}

export function validate(write) {
  return write.after?.code === "bad"
    ? [{ field: "code", code: "STUB_BAD_CODE", message: "The code is bad" }]
    : [];
}
