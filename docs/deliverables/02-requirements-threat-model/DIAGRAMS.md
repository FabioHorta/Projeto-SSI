# Diagrams made in mermaid

## 1. AT-20, public-key substitution in a collective opening

```mermaid
sequenceDiagram
    %% caption: AT-20 variant (c), a backend that swaps the requester's ephemeral key in a collective opening, and the browser check that stops it.
    participant R as Requester browser
    participant S as Compromised backend
    participant P as Participant browser
    R->>S: Open request, signed by the initiator (file, revision, policy, ephemeral key E, expiry)
    S->>P: Forward the request, but with E replaced by the attacker key X
    alt Without request verification (attack succeeds)
        P->>S: Approval, share re-encrypted for X
        S->>S: Collect k shares, rebuild the DEK, decrypt the stored ciphertext
    else With request verification (since 2026-12-06)
        P->>P: Check the initiator signature and the manifest binding
        P-->>S: Signature does not match the altered request, no approval and no share are sent
    end
    Note over R,P: Residual risk, a wrong public key at first contact. Both fingerprints must be confirmed through an independent channel.
```

## 2. AT-08, tampering with the audit chain
 

```mermaid
flowchart LR
    %% caption: AT-08, three ways to tamper with the audit chain and where each one is detected or not.
    subgraph LOG[Audit log in the database]
        direction LR
        E1[Event 1] --> E2[Event 2] --> E3[Event 3] --> E4[Event 4] --> E5[Event 5]
    end
    E3 -.->|covered by| CP[Signed checkpoint, sequence 3, hash of event 3, count 3]
    CP --> EXT[(External stores, Supabase and MinIO Object Lock)]
    V[Independent verifier] -->|reads| EXT
    V -->|recomputes the chain| LOG
    A1[Attack 1, edit, delete or reorder a record] -.-> E2
    A1 --> D1[Detected, the hash links no longer match]
    A2[Attack 2, rewrite the whole chain consistently] -.-> LOG
    A2 --> D2[Detected, the history diverges from the signed checkpoint]
    A3[Attack 3, drop events 4 and 5 after the last checkpoint] -.-> E5
    A3 --> R3[Residual risk, a valid prefix cannot show that later events existed]
    classDef attack fill:#fdecec,stroke:#b94a48,color:#5a1a1a
    classDef ok fill:#e8f5ec,stroke:#3c8a55,color:#173d26
    classDef risk fill:#fff4dc,stroke:#c28a00,color:#5a4000
    class A1,A2,A3 attack
    class D1,D2 ok
    class R3 risk
```

## 3. AT-07 and AT-22, the limits of cryptographic deletion
 
 
```mermaid
flowchart TB
    %% caption: AT-07 and AT-22, what a file deletion guarantees and the two ways material kept from before the deletion escapes that guarantee.
    DEL[Deletion destroys the per-file KE in OpenBao] --> BAK[Backups of the database and MinIO hold only ciphertext and wrapped envelopes]
    BAK --> OK[Blocked, without the KE nobody can unwrap the envelope]
    subgraph OUT[Outside the guarantee, material kept from before the deletion]
        direction TB
        S7[AT-07, KMS snapshot taken before the deletion plus the unseal quorum] --> R7[The KE exists again after a restore]
        R7 --> W7[The old envelope can be unwrapped again]
        S22[AT-22, a recipient kept the released RSA wrapper, the ciphertext and a private key] --> W22[The DEK is recovered offline without the KMS]
    end
    DEL -.-> OUT
    POST[A snapshot taken after the deletion] --> NO[The KE is not restored, T10 confirmed this]
    classDef ok fill:#e8f5ec,stroke:#3c8a55,color:#173d26
    classDef risk fill:#fff4dc,stroke:#c28a00,color:#5a4000
    class OK,NO ok
    class W7,W22 risk
```