/*  =====================================================================
 * | file: key-store.js                                                 |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Local persistence of the user's key vault: the two      |
 * |            password-encrypted private-key blobs, the public JWKs   |
 * |            and the server-assigned key IDs, in IndexedDB (browser) |
 * |            or in memory (tests).                                   |
 * |                                                                    |
 * |                                                                    |
 * | Rules (docs/reviews/OWNER-FLOW-INTEGRATION-DESIGN.md):             |
 * |  - Only ENCRYPTED private keys, public keys and non-secret IDs     |
 * |    are stored. Never the password, never an unlocked key.          |
 * |  - One record per authenticated user (IndexedDB is already scoped  |
 * |    by origin).                                                     |
 * |  - A vault is never silently overwritten: create() fails if one    |
 * |    exists, replace() fails if none exists.                         |
 * ======================================================================
*/

import { FormatError } from './errors.js'
import { UUID_RE } from './params.js'

export const VAULT_RECORD_VERSION = 1
export const VAULT_PHASES = new Set(['staged', 'registered'])

const DB_NAME = 'ssi-key-vault'
const DB_VERSION = 1
const STORE_NAME = 'vaults'

const RECORD_FIELDS = [
    'version', 'user_id', 'phase',
    'rsa_private_blob', 'signing_private_blob',
    'rsa_public_jwk', 'signing_public_jwk',
    'rsa_key_id', 'signing_key_id', 'challenge_id'
]

// Anonymous accounts also keep their server-generated pseudonym in the record: without it the
// user could not request a login challenge again. Absent (or null) for non-anonymous vaults.
const PSEUDONYM_RE = /^anon-[A-Za-z0-9_-]{1,59}$/

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v)

/**
 * Validates the shape of a vault record. It does not (and cannot) check the
 * cryptography: unlockKeyVault does that.
 *
 * phase 'staged':     keys exist locally; key IDs / challenge_id are either all
 *                     null (server not contacted yet) or filled in while the
 *                     registration is in flight.
 * phase 'registered': both server key IDs are known.
 * @returns {object} the same record
 * @throws {FormatError}
 */
export function validateVaultRecord(r) {
    if (!isObject(r)) throw new FormatError('vault record must be an object')
    const expected = Object.hasOwn(r, 'pseudonym') ? [...RECORD_FIELDS, 'pseudonym'] : RECORD_FIELDS
    if (Object.keys(r).sort().join() !== [...expected].sort().join())
        throw new FormatError('vault record fields mismatch')
    if (Object.hasOwn(r, 'pseudonym') && r.pseudonym !== null
        && !(typeof r.pseudonym === 'string' && PSEUDONYM_RE.test(r.pseudonym)))
        throw new FormatError('invalid pseudonym')
    if (r.version !== VAULT_RECORD_VERSION) throw new FormatError('unsupported vault record version')
    if (!isUuid(r.user_id)) throw new FormatError('invalid user_id')
    if (!VAULT_PHASES.has(r.phase)) throw new FormatError('invalid vault phase')

    for (const f of ['rsa_private_blob', 'signing_private_blob', 'rsa_public_jwk', 'signing_public_jwk'])
        if (!isObject(r[f])) throw new FormatError(`invalid ${f}`)

    for (const f of ['rsa_key_id', 'signing_key_id', 'challenge_id'])
        if (r[f] !== null && !isUuid(r[f])) throw new FormatError(`invalid ${f}`)

    const idsSet = r.rsa_key_id !== null || r.signing_key_id !== null
    if (idsSet && (r.rsa_key_id === null || r.signing_key_id === null))
        throw new FormatError('key IDs must be set together')
    if (idsSet && r.rsa_key_id === r.signing_key_id) throw new FormatError('key IDs must differ')
    if (r.phase === 'registered' && !idsSet) throw new FormatError('registered vault needs key IDs')
    if (r.challenge_id !== null && !idsSet) throw new FormatError('challenge staged without key IDs')

    return r
}

const clone = (v) => structuredClone(v)

/**
 * In-memory store with the same contract as the IndexedDB one. Meant for tests
 * and for non-browser callers.
 */
export function createMemoryKeyStore() {
    const map = new Map()
    return {
        async get(userId) {
            return map.has(userId) ? clone(map.get(userId)) : null
        },
        async create(record) {
            validateVaultRecord(record)
            if (map.has(record.user_id)) throw new FormatError('a key vault already exists for this user')
            map.set(record.user_id, clone(record))
        },
        async replace(record) {
            validateVaultRecord(record)
            if (!map.has(record.user_id)) throw new FormatError('no key vault to replace')
            map.set(record.user_id, clone(record))
        },
        async remove(userId) {
            map.delete(userId)
        }
    }
}

// ---- IndexedDB ---------------------------------------------------------------

const request = (req) => new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
})

const transactionDone = (tx) => new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error)
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'))
})

function openDatabase(indexedDB) {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, DB_VERSION)
        req.onupgradeneeded = () => {
            const db = req.result
            if (!db.objectStoreNames.contains(STORE_NAME))
                db.createObjectStore(STORE_NAME, { keyPath: 'user_id' })
        }
        req.onsuccess = () => resolve(req.result)
        req.onerror = () => reject(req.error)
        req.onblocked = () => reject(new Error('IndexedDB open blocked by another tab'))
    })
}

/**
 * IndexedDB-backed store. `indexedDB` is injectable only so it can be tested
 * outside a browser; in the app just call createIndexedDbKeyStore().
 *
 * create() and replace() each run in ONE readwrite transaction, so the
 * "never overwrite" rules cannot race with another tab.
 */
export function createIndexedDbKeyStore(indexedDB = globalThis.indexedDB) {
    if (!indexedDB) throw new FormatError('IndexedDB is not available in this context')
    let dbPromise = null
    const db = () => (dbPromise ??= openDatabase(indexedDB))

    return {
        async get(userId) {
            const database = await db()
            const tx = database.transaction(STORE_NAME, 'readonly')
            const record = await request(tx.objectStore(STORE_NAME).get(userId))
            return record === undefined ? null : record
        },
        async create(record) {
            validateVaultRecord(record)
            const database = await db()
            const tx = database.transaction(STORE_NAME, 'readwrite')
            const done = transactionDone(tx)
            const store = tx.objectStore(STORE_NAME)
            if ((await request(store.count(record.user_id))) > 0) {
                tx.abort()
                await done.catch(() => { })
                throw new FormatError('a key vault already exists for this user')
            }
            store.add(record)
            await done
        },
        async replace(record) {
            validateVaultRecord(record)
            const database = await db()
            const tx = database.transaction(STORE_NAME, 'readwrite')
            const done = transactionDone(tx)
            const store = tx.objectStore(STORE_NAME)
            if ((await request(store.count(record.user_id))) === 0) {
                tx.abort()
                await done.catch(() => { })
                throw new FormatError('no key vault to replace')
            }
            store.put(record)
            await done
        },
        async remove(userId) {
            const database = await db()
            const tx = database.transaction(STORE_NAME, 'readwrite')
            const done = transactionDone(tx)
            tx.objectStore(STORE_NAME).delete(userId)
            await done
        },
        /** Closes the connection (tests / logout). A later call reopens it. */
        async close() {
            if (!dbPromise) return
            const database = await dbPromise
            database.close()
            dbPromise = null
        }
    }
}
