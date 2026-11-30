import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { AuthenticationError, FormatError } from '../crypto/src/errors.js';
import * as files from '../crypto/src/files.js';
import * as vault from '../crypto/src/key-vault.js';
import { SHAMIR_MAX_PARTICIPANTS } from '../crypto/src/params.js';
import {
    MAX_SHARE_BYTES, buildShareEnvelopes, decryptShare, encryptShare, openShareEnvelope,
    shareCommitment, verifyShareCommitment,
} from '../crypto/src/share-envelopes.js';
import { combineDek } from '../crypto/src/sharing.js';

const N = 5;
const K = 3;
const fileId = files.generateFileId();
const revision = 1;
let people;
let dek;
let built;

before(async () => {
    people = [];
    for (let i = 0; i < N; i++) {
        const pair = await vault.generateRsaKeyPair();
        people.push({ pair, participantId: crypto.randomUUID(), rsaKeyId: crypto.randomUUID(), rsaPublicKey: pair.publicKey });
    }
    dek = await files.generateDek();
    built = await buildShareEnvelopes({ dek, k: K, participants: people, fileId, revision });
});

const ctx = (shareIndex, extra = {}) => ({ fileId, revision, shareIndex, ...extra });

test('every envelope is exactly 384 bytes, indexed 1..n, with distinct digests and commitments', () => {
    assert.equal(built.length, N);
    built.forEach((entry, i) => {
        assert.equal(entry.envelope.length, 384);
        assert.equal(entry.share_index, i + 1);
        assert.equal(entry.participant_id, people[i].participantId);
        assert.equal(entry.rsa_key_id, people[i].rsaKeyId);
        assert.match(entry.envelope_sha256, /^[0-9a-f]{64}$/);
        assert.match(entry.share_commitment, /^[0-9a-f]{64}$/);
    });
    assert.equal(new Set(built.map((b) => b.envelope_sha256)).size, N);
    assert.equal(new Set(built.map((b) => b.share_commitment)).size, N);
});

test('any k participants recover a DEK that decrypts the file; fewer than k cannot', async () => {
    const content = await files.encryptContent(dek, new TextEncoder().encode('threshold secret'), fileId, revision);
    const open = (i) => openShareEnvelope({
        envelope: built[i].envelope, rsaPrivateKey: people[i].pair.privateKey,
        context: ctx(i + 1), commitment: built[i].share_commitment,
    });
    for (const subset of [[0, 1, 2], [4, 2, 0], [1, 3, 4]]) {
        const shares = await Promise.all(subset.map(open));
        const rebuilt = await combineDek(shares);
        const text = await files.decryptContent(rebuilt, content.nonce, content.ciphertext, fileId, revision);
        assert.equal(new TextDecoder().decode(text), 'threshold secret');
    }
    const two = await Promise.all([0, 1].map(open));
    await assert.rejects(combineDek(two), FormatError);
});

test('a participant cannot open somebody else\'s envelope', async () => {
    await assert.rejects(decryptShare(built[0].envelope, people[1].pair.privateKey, ctx(1)), AuthenticationError);
});

test('an envelope only opens in its own context (file, revision-bound index, request)', async () => {
    const key = people[0].pair.privateKey;
    await decryptShare(built[0].envelope, key, ctx(1));
    await assert.rejects(decryptShare(built[0].envelope, key, ctx(2)), AuthenticationError);
    await assert.rejects(
        decryptShare(built[0].envelope, key, { fileId: files.generateFileId(), revision, shareIndex: 1 }),
        AuthenticationError);
    await assert.rejects(
        decryptShare(built[0].envelope, key, ctx(1, { requestId: crypto.randomUUID() })),
        AuthenticationError);
});

test('a tampered envelope is rejected', async () => {
    const bad = new Uint8Array(built[0].envelope);
    bad[10] ^= 1;
    await assert.rejects(decryptShare(bad, people[0].pair.privateKey, ctx(1)), AuthenticationError);
    await assert.rejects(decryptShare(bad.slice(1), people[0].pair.privateKey, ctx(1)), FormatError);
});

test('a substituted share is caught by the commitment', async () => {
    const other = await buildShareEnvelopes({ dek, k: K, participants: people, fileId, revision });
    await assert.rejects(openShareEnvelope({
        envelope: other[0].envelope, rsaPrivateKey: people[0].pair.privateKey,
        context: ctx(1), commitment: built[0].share_commitment,
    }), AuthenticationError);
});

test('commitments bind the share, file and index', async () => {
    const share = await decryptShare(built[0].envelope, people[0].pair.privateKey, ctx(1));
    assert.equal(await verifyShareCommitment(share, ctx(1), built[0].share_commitment), true);
    assert.equal(await verifyShareCommitment(share, ctx(2), built[0].share_commitment), false);
    assert.notEqual(await shareCommitment(share, { fileId: files.generateFileId(), revision, shareIndex: 1 }),
        built[0].share_commitment);
    await assert.rejects(verifyShareCommitment(share, ctx(1), 'XYZ'), FormatError);
});

test('a participant can forward a share to a request key, bound to that request', async () => {
    const request = crypto.randomUUID();
    const ephemeral = await vault.generateRsaKeyPair();
    const share = await decryptShare(built[1].envelope, people[1].pair.privateKey, ctx(2));
    const forwarded = await encryptShare(share, ephemeral.publicKey, ctx(2, { requestId: request }));
    assert.equal(forwarded.length, 384);
    assert.deepEqual(await decryptShare(forwarded, ephemeral.privateKey, ctx(2, { requestId: request })), share);
    await assert.rejects(
        decryptShare(forwarded, ephemeral.privateKey, ctx(2, { requestId: crypto.randomUUID() })),
        AuthenticationError);
    await assert.rejects(decryptShare(forwarded, ephemeral.privateKey, ctx(2)), AuthenticationError);
});

test('participant and parameter limits are enforced', async () => {
    const one = people[0];
    const many = Array.from({ length: SHAMIR_MAX_PARTICIPANTS + 1 }, () => (
        { participantId: crypto.randomUUID(), rsaKeyId: crypto.randomUUID(), rsaPublicKey: one.rsaPublicKey }));
    await assert.rejects(buildShareEnvelopes({ dek, k: 2, participants: many, fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopes({ dek, k: 2, participants: people.slice(0, 1), fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopes({ dek, k: 1, participants: people, fileId, revision }), FormatError);
    await assert.rejects(buildShareEnvelopes({ dek, k: 6, participants: people, fileId, revision }), FormatError);
    await assert.rejects(
        buildShareEnvelopes({ dek, k: 2, participants: [people[0], { ...people[1], participantId: people[0].participantId }], fileId, revision }),
        FormatError);
    await assert.rejects(encryptShare(new Uint8Array(MAX_SHARE_BYTES + 1), one.rsaPublicKey, ctx(1)), FormatError);
    await assert.rejects(encryptShare(new Uint8Array(0), one.rsaPublicKey, ctx(1)), FormatError);
    await assert.rejects(encryptShare(new Uint8Array(35), one.rsaPublicKey, ctx(11)), FormatError);
    await assert.rejects(encryptShare(new Uint8Array(35), one.rsaPublicKey, ctx(0)), FormatError);
});

test('envelopes work with keys that went through the encrypted vault and SPKI export/import', async () => {
    const pair = await vault.generateRsaKeyPair();
    const blob = await vault.exportPrivateKeyEncrypted(pair.privateKey, 'pw', 'rsa');
    const privateKey = await vault.importPrivateKeyEncrypted(blob, 'pw');
    const publicKey = await vault.importPublicKey(await vault.exportPublicKey(pair.publicKey), 'rsa');
    const share = new Uint8Array(35).fill(9);
    const envelope = await encryptShare(share, publicKey, ctx(3));
    assert.deepEqual(await decryptShare(envelope, privateKey, ctx(3)), share);
});