import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { FormatError } from '../crypto/src/errors.js';
import * as files from '../crypto/src/files.js';
import * as vault from '../crypto/src/key-vault.js';
import {
    buildCollectivePolicy, computePolicyDigest, validateCollectivePolicy, verifyPolicyDigest,
} from '../crypto/src/collective-policy.js';
import { buildShareEnvelopesLib } from '../crypto/src/share-envelopes.js';

const N = 5;
const K = 3;
const fileId = files.generateFileId();
let people;
let entries;
let policy;

before(async () => {
    people = [];
    for (let i = 0; i < N; i++) {
        const pair = await vault.generateRsaKeyPair();
        people.push({ participantId: crypto.randomUUID(), rsaKeyId: crypto.randomUUID(), rsaPublicKey: pair.publicKey });
    }
    const dek = await files.generateDek();
    entries = await buildShareEnvelopesLib({ dek, k: K, participants: people, fileId, revision: 1 });
    policy = buildCollectivePolicy({
        policyId: crypto.randomUUID(), fileId, revision: 1, ownerId: people[0].participantId, k: K, entries,
    });
});

const clone = () => structuredClone(policy);

test('policy digest is 64 lowercase hex, stable, and verifies', async () => {
    const digest = await computePolicyDigest(policy);
    assert.match(digest, /^[0-9a-f]{64}$/);
    assert.equal(await computePolicyDigest(clone()), digest);
    assert.equal(await verifyPolicyDigest(policy, digest), true);
    await assert.rejects(verifyPolicyDigest(policy, 'XYZ'), FormatError);
});

test('changing the threshold, a recipient or the owner changes the digest', async () => {
    const digest = await computePolicyDigest(policy);
    const lowerK = clone(); lowerK.threshold_k = 2;
    assert.notEqual(await computePolicyDigest(lowerK), digest);
    const swapped = clone(); swapped.recipients[1].share_commitment = policy.recipients[2].share_commitment;
    assert.notEqual(await computePolicyDigest(swapped), digest);
    const owner = clone(); owner.owner_id = people[1].participantId;
    assert.notEqual(await computePolicyDigest(owner), digest);
    assert.equal(await verifyPolicyDigest(lowerK, digest), false);
});

test('recipients out of order, duplicated or without the owner are rejected', () => {
    const reversed = clone(); reversed.recipients.reverse();
    assert.throws(() => validateCollectivePolicy(reversed), FormatError);
    const dupPerson = clone(); dupPerson.recipients[1].participant_id = dupPerson.recipients[0].participant_id;
    assert.throws(() => validateCollectivePolicy(dupPerson), FormatError);
    const dupIndex = clone(); dupIndex.recipients[1].share_index = 1;
    assert.throws(() => validateCollectivePolicy(dupIndex), FormatError);
    const noOwner = clone(); noOwner.owner_id = crypto.randomUUID();
    assert.throws(() => validateCollectivePolicy(noOwner), FormatError);
});

test('k, n and closed-object rules are enforced', () => {
    for (const [field, value] of [['threshold_k', 1], ['threshold_k', 6], ['total_n', 4], ['sharing_mode', 'direct'],
    ['domain', 'other'], ['revision', 0]]) {
        const bad = clone(); bad[field] = value;
        assert.throws(() => validateCollectivePolicy(bad), FormatError, field);
    }
    const extra = clone(); extra.policy_digest = 'a'.repeat(64);
    assert.throws(() => validateCollectivePolicy(extra), FormatError);
    const extraRecipient = clone(); extraRecipient.recipients[0].note = 'x';
    assert.throws(() => validateCollectivePolicy(extraRecipient), FormatError);
});

test('buildCollectivePolicy orders recipients by share_index', () => {
    const shuffled = [entries[3], entries[0], entries[4], entries[1], entries[2]];
    const built = buildCollectivePolicy({
        policyId: policy.policy_id, fileId, revision: 1, ownerId: people[0].participantId, k: K, entries: shuffled,
    });
    assert.deepEqual(built, policy);
});
