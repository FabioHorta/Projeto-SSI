import process from 'node:process';
import { prepareDirectUpload } from '../../shared-flow.js';
import { generateRsaKeyPair, exportRegistrationJwk } from '../../crypto/src/key-vault.js';
import { generateSigningKeyPair } from '../../crypto/src/signatures.js';
import { canonicalize, toBase64Url } from '../../crypto/src/encoding.js';

const signing = await generateSigningKeyPair();
const signingId = crypto.randomUUID();
const participants = await Promise.all(['owner', 'recipient'].map(async name => {
    const rsa = await generateRsaKeyPair();
    return { id: crypto.randomUUID(), name,
        rsa: { id: crypto.randomUUID(), public_jwk: await exportRegistrationJwk(rsa.publicKey) } };
}));
const prepared = await prepareDirectUpload({
    vault: { ownerId: participants[0].id, signingKeyId: signingId, signingPrivateKey: signing.privateKey },
    bytes: new TextEncoder().encode('Synthetic direct sharing interoperability vector.'),
    filename: 'relat?rio direto.txt', mime: 'text/plain', participants,
});
const payload = Object.fromEntries(await Promise.all([...prepared.body.entries()].map(async ([name, value]) => {
    if (name === 'content') return [name, toBase64Url(new Uint8Array(await value.arrayBuffer()))];
    return [name, name === 'signature' ? value : JSON.parse(value)];
})));
process.stdout.write(JSON.stringify({ payload, participants, signing_id: signingId,
    signing_jwk: await exportRegistrationJwk(signing.publicKey),
    canonical_manifest: canonicalize(payload.manifest), canonical_policy: canonicalize(payload.policy),
    canonical_metadata: canonicalize(payload.encrypted_metadata),
}));
