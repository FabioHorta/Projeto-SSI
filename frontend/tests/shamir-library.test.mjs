import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { AuthenticationError, FormatError } from '../crypto/src/errors.js';
import * as files from '../crypto/src/files.js';
import * as vault from '../crypto/src/key-vault.js';
import { SHAMIR_MAX_PARTICIPANTS } from '../crypto/src/params.js';
import { LIB_SHARE_BYTES, combineDekLib, splitDekLib } from '../crypto/src/shamir-library.js';
import { buildShareEnvelopesLib, openShareEnvelope } from '../crypto/src/share-envelopes.js';

const N = 5;
const K = 3;
const fileId = files.generateFileId();
const revision = 1;
let dek;
let people;
let built;

const rawOf = async (key) => new Uint8Array(await crypto.subtle.exportKey('raw', key));

before(async () => {
    dek = await files.generateDek();
    people = [];
    for (let i = 0; i < N; i++) {
        const pair = await vault.generateRsaKeyPair();
        people.push({ pair, participantId: crypto.randomUUID(), rsaKeyId: crypto.randomUUID(), rsaPublicKey: pair.publicKey });
    }
    built = await buildShareEnvelopesLib({ dek, k: K, participants: people, fileId, revision });
});

test('library shares are 33 opaque bytes and any k recover the DEK', async () => {
    const shares = await splitDekLib(dek, K, N);
    assert.equal(shares.length, N);
    shares.forEach((s) => assert.equal(s.length, LIB_SHARE_BYTES));
    for (const subset of [[0, 1, 2], [4, 2, 0], [1, 3, 4]]) {
        const rebuilt = await combineDekLib(subset.map((i) => shares[i]), K);
        assert.deepEqual(await rawOf(rebuilt), await rawOf(dek));
    }
});

test('fewer than k shares are refused by the adapter (the library would return wrong bytes)', async () => {
    const shares = await splitDekLib(dek, K, N);
    await assert.rejects(combineDekLib(shares.slice(0, 2), K), FormatError);
});

test('k comes from the caller: a wrong k is not hidden by the share bytes', async () => {
    const shares = await splitDekLib(dek, K, N);
    // with k=2 the adapter uses 2 shares: it does not fail, it yields a different key
    const wrong = await combineDekLib(shares.slice(0, 2), 2);
    assert.notDeepEqual(await rawOf(wrong), await rawOf(dek));
    await assert.rejects(combineDekLib(shares, 1), FormatError);
});

test('duplicates, malformed shares and bad sizes are rejected', async () => {
    const shares = await splitDekLib(dek, 2, 3);
    await assert.rejects(combineDekLib([shares[0], shares[0]], 2), FormatError);
    await assert.rejects(combineDekLib([shares[0], shares[1].slice(1)], 2), FormatError);
    await assert.rejects(combineDekLib([shares[0], 'x'], 2), FormatError);
    await assert.rejects(combineDekLib('nope', 2), FormatError);
    await assert.rejects(splitDekLib(dek, 1, 3), FormatError);
    await assert.rejects(splitDekLib(dek, 3, 2), FormatError);
    await assert.rejects(splitDekLib(dek, 2, SHAMIR_MAX_PARTICIPANTS + 1), FormatError);
});

test('a wrong share gives a wrong DEK silently; the content tag catches it', async () => {
    const content = await files.encryptContent(dek, new TextEncoder().encode('secret'), fileId, revision);
    const shares = await splitDekLib(dek, K, N);
    const bad = new Uint8Array(shares[0]);
    bad[0] ^= 1;
    const rebuilt = await combineDekLib([bad, shares[1], shares[2]], K);
    await assert.rejects(files.decryptContent(rebuilt, content.nonce, content.ciphertext, fileId, revision));
});

test('envelope entries: 384 bytes, labels 1..n, distinct digests and commitments', () => {
    assert.equal(built.length, N);
    built.forEach((entry, i) => {
        assert.equal(entry.envelope.length, 384);
        assert.equal(entry.share_index, i + 1);
        assert.equal(entry.participant_id, people[i].participantId);
        assert.equal(entry.rsa_key_id, people[i].rsaKeyId);
    });
    assert.equal(new Set(built.map((b) => b.envelope_sha256)).size, N);
    assert.equal(new Set(built.map((b) => b.share_commitment)).size, N);
});

test('round trip through envelopes: any k participants decrypt the file; fewer cannot', async () => {
    const content = await files.encryptContent(dek, new TextEncoder().encode('threshold secret'), fileId, revision);
    const open = (i) => openShareEnvelope({
        envelope: built[i].envelope, rsaPrivateKey: people[i].pair.privateKey,
        context: { fileId, revision, shareIndex: i + 1 }, commitment: built[i].share_commitment,
    });
    for (const subset of [[0, 1, 2], [4, 2, 0], [1, 3, 4]]) {
        const rebuilt = await combineDekLib(await Promise.all(subset.map(open)), K);
        const text = await files.decryptContent(rebuilt, content.nonce, content.ciphertext, fileId, revision);
        assert.equal(new TextDecoder().decode(text), 'threshold secret');
    }
    await assert.rejects(combineDekLib(await Promise.all([0, 1].map(open)), K), FormatError);
});

test('a substituted share is caught by the commitment', async () => {
    const other = await buildShareEnvelopesLib({ dek, k: K, participants: people, fileId, revision });
    await assert.rejects(openShareEnvelope({
        envelope: other[0].envelope, rsaPrivateKey: people[0].pair.privateKey,
        context: { fileId, revision, shareIndex: 1 }, commitment: built[0].share_commitment,
    }), AuthenticationError);
});

test('participant and parameter limits are enforced by the library builder', async () => {
    const one = people[0];
    const many = Array.from({ length: SHAMIR_MAX_PARTICIPANTS + 1 }, () => (
        { participantId: crypto.randomUUID(), rsaKeyId: crypto.randomUUID(), rsaPublicKey: one.rsaPublicKey }));
    await assert.rejects(buildShareEnvelopesLib({ dek, k: 2, participants: many, fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopesLib({ dek, k: 2, participants: people.slice(0, 1), fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopesLib({ dek, k: 1, participants: people, fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopesLib({ dek, k: 6, participants: people, fileId, revision }), FormatError);
    await assert.rejects(
        buildShareEnvelopesLib({ dek, k: 2, participants: [people[0], { ...people[1], participantId: people[0].participantId }], fileId, revision }),
        FormatError);
});
