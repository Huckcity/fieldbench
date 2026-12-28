/**
 * Carries files picked on a guide page (/dbc-viewer/, /blf-mf4-viewer/) into the workbench.
 * They wait in this browser's IndexedDB for the length of one navigation; nothing is uploaded.
 */

const DB = "fieldbench-handover";
const STORE = "files";
const MAX_AGE_MS = 60_000;

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function run(db, fn) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(req?.result);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

export async function handOverFiles(files) {
  const db = await open();
  await run(db, (store) => store.put({ at: Date.now(), files: [...files] }, "pending"));
  db.close();
}

/** The files waiting for this page load, if any; they are removed as they are read. */
export async function takeHandedOverFiles() {
  try {
    const db = await open();
    const entry = await run(db, (store) => {
      const req = store.get("pending");
      store.delete("pending");
      return req;
    });
    db.close();
    return entry && Date.now() - entry.at < MAX_AGE_MS ? entry.files : [];
  } catch {
    return []; // storage blocked: the workbench still opens
  }
}
