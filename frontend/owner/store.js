/** IndexedDB commits encrypted vault records atomically; passwords and CryptoKeys never enter this store. */
export async function openVaultStore(factory = globalThis.indexedDB) {
  const db = await new Promise((resolve, reject) => {
    const request = factory.open('cloud-owner-vault-v1', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('vaults', { keyPath: 'local_id' });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(Error('Local key storage unavailable.'));
    request.onblocked = () => reject(Error('Close other application tabs before upgrading local storage.'));
  });
  const transaction = (mode, operation) => new Promise((resolve, reject) => {
    const tx = db.transaction('vaults', mode);
    const request = operation(tx.objectStore('vaults'));
    tx.oncomplete = () => resolve(request.result);
    tx.onabort = tx.onerror = () => reject(Error('Local key storage transaction failed.'));
  });
  return {
    get: id => transaction('readonly', s => s.get(id)),
    put: row => transaction('readwrite', s => s.put(row)),
    async list(owner) { return (await transaction('readonly', s => s.getAll())).filter(r => r.owner_id === owner); },
    close: () => db.close(),
  };
}
