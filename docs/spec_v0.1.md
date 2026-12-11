**Table of contents**

- [1. Requirements](#1-requirements)
- [2. Cryptography standards and protocols](#2-cryptography-standards-and-protocols)
    - [2.1 UA standards register](#21-ua-standards-register)
    - [2.2 Other standards](#22-other-standards)
- [3. Entities](#3-entities)
    - [3.1 Trust assumptions](#31-trust-assumptions)
        - [3.1.1 User (and client app)](#311-user-and-client-app)
        - [3.1.2 User's token](#312-users-token)
        - [3.1.3 CA (and client app)](#313-ca-and-client-app)
        - [3.1.4 CA's token](#314-cas-token)
        - [3.1.5 Server](#315-server)
- [4. Public Key Infrastructure](#4-public-key-infrastructure)
    - [4.1 Keys](#41-keys)
    - [4.2 Certificate profile](#42-certificate-profile)
    - [4.3 Subject Key Identifier (SKI)](#43-subject-key-identifier-ski)
    - [4.4 UserID](#44-userid)
    - [4.5 CA](#45-ca)
    - [4.6 Certificate management](#46-certificate-management)
- [5. Cryptographic Protocols](#5-cryptographic-protocols)
    - [5.1 Overview](#51-overview)
        - [5.1.1 Time](#511-time)
    - [5.2 Token interface (PKCS #11)](#52-token-interface-pkcs-11)
        - [5.2.1 Session](#521-session)
        - [5.2.2 Initialize new token `InitToken`](#522-initialize-new-token-inittoken)
        - [5.2.3 Generate new key pair `GenerateKeyPair(usage)`](#523-generate-new-key-pair-generatekeypairusage)
        - [5.2.4 Generate new ephemeral key `GenerateEphemeral`](#524-generate-new-ephemeral-key-generateephemeral)
        - [5.2.5 Search for the key `FindKey(keyClass, id)`](#525-search-for-the-key-findkeykeyclass-id)
        - [5.2.6 Get public key by object
          `PublicPoint(hPublicKey)`](#526-get-public-key-by-object-publicpointhpublickey)
        - [5.2.7 Destroy key (object) `Destroy(hObject)`](#527-destroy-key-object-destroyhobject)
        - [5.2.8 Sign message `Sign(hash)`](#528-sign-message-signhash)
        - [5.2.9 Derive key encryption key
          `DeriveKEK(hPrivate, point, ukm, role)`](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)
        - [5.2.10 Get random bytes `Random(n)`](#5210-get-random-bytes-randomn)
        - [5.2.11 Import content encryption key `ImportCEK(cek)`](#5211-import-content-encryption-key-importcekcek)
        - [5.2.12 Wrap content encryption key `WrapCEK(hKek, hCek)`](#5212-wrap-content-encryption-key-wrapcekhkek-hcek)
        - [5.2.13 Unwrap content encryption key
          `UnwrapCEK(hKek, wrapped)`](#5213-unwrap-content-encryption-key-unwrapcekhkek-wrapped)
        - [5.2.14 Save certificate after it was issued
          `StoreCertificate(usage, cert)`](#5214-save-certificate-after-it-was-issued-storecertificateusage-cert)
        - [5.2.15 Read saved certificates `ReadCertificates`](#5215-read-saved-certificates-readcertificates)
    - [5.3 Enrolment](#53-enrolment)
        - [5.3.1 Token initialization](#531-token-initialization)
        - [5.3.2 Invite](#532-invite)
        - [5.3.3 CMC messages](#533-cmc-messages)
        - [5.3.4 `PKIData` with the certification requests](#534-pkidata-with-the-certification-requests)
        - [5.3.5 `PKIResponse` with the challenge](#535-pkiresponse-with-the-challenge)
        - [5.3.6 `PKIData` with the decrypted challenge](#536-pkidata-with-the-decrypted-challenge)
        - [5.3.7 `PKIResponse` with the certificates](#537-pkiresponse-with-the-certificates)
    - [5.4 Revocation](#54-revocation)
    - [5.5 Authentication](#55-authentication)
        - [5.5.1 Session end](#551-session-end)
        - [5.5.2 Failed authentications](#552-failed-authentications)
        - [5.5.3 Client lock and re-authentication](#553-client-lock-and-re-authentication)
    - [5.6 Message structure](#56-message-structure)
        - [5.6.1 OuterEnvelope](#561-outerenvelope)
        - [5.6.2 EnvelopedData](#562-envelopeddata)
        - [5.6.3 SignedData](#563-signeddata)
        - [5.6.4 Payload](#564-payload)
        - [5.6.5 Attachments](#565-attachments)
    - [5.7 Sending protocol](#57-sending-protocol)
    - [5.8 Receiving protocol](#58-receiving-protocol)
        - [5.8.1 Verification order](#581-verification-order)
    - [5.9 Key derivation](#59-key-derivation)
    - [5.10 Key wrap](#510-key-wrap)
    - [5.11 Public point validation](#511-public-point-validation)
    - [5.12 Parameters and constants](#512-parameters-and-constants)
        - [5.12.1 Sizes and times](#5121-sizes-and-times)
        - [5.12.2 Object identifiers](#5122-object-identifiers)
        - [5.12.3 Strings and labels](#5123-strings-and-labels)
        - [5.12.4 Fixed field values](#5124-fixed-field-values)
        - [5.12.5 PKCS #11 constants (sisp11 v1.12, `pkcs11t-ua.h`)](#5125-pkcs-11-constants-sisp11-v112-pkcs11t-uah)
        - [5.12.6 Byte layouts](#5126-byte-layouts)
- [6. Assumptions and known problems](#6-assumptions-and-known-problems)
    - [6.1 The server cannot verify who submitted a message](#61-the-server-cannot-verify-who-submitted-a-message)
    - [6.2 Decrypted content is parsed before its signature is verified](#62-decrypted-content-is-parsed-before-its-signature-is-verified)
    - [6.3 Certificate lifetimes are not reconciled with message and app lifetimes](#63-certificate-lifetimes-are-not-reconciled-with-message-and-app-lifetimes)
    - [6.4 Anyone who knows a UserID can keep it in cooldown](#64-anyone-who-knows-a-userid-can-keep-it-in-cooldown)

# 1. Requirements

**R1**. "Asynchronous email system".
Users send messages (with attachments) to one or more recipients. Recipients need not be online. The server stores every
message until it expires, whether or not it has been fetched.

**R2**. "Token identifies the user".
Every user is identified by the keys on their DIAMOND 2000 token. One token = one person, permanently.

**R3.**  "Keys never leave the token".
All user private keys are generated in and never leave the token. No private user key material is stored on any device
or server, in any form (including encrypted).

**R4.** "Any device."
A user can use any supported device with their token plugged in to authenticate, send, and download and decrypt the
messages addressed to them. Devices hold no persistent secrets.

**R5.** "Platforms".

1. Windows x64 / arm64 (token via PC/SC, no driver needed).
2. Android, arm64-v8a only (token via USB OTG; the app passes the USB file descriptor to sisp11).
3. macOS is used for development and testing only.

**R6.** "Certificate Authorities (CAs) bind a public key to the person".
The CA issues a one-time enrolment code to the person. The user's app generates the keys on the user's own token and
asks for the certificates. The CA never generates, sees or holds a user's private keys.

**R7.** "Retention".
Messages, attachments, and metadata are deleted from the server 24 hours after submission. Clients delete local copies
after the same period by default. Messages cannot be deleted from the server earlier (v1).

**R8.** "Key loss is not handled".
A lost, broken, or locked token means the user loses access to their mailbox. Administrators revoke the old key and
invite the user again, who enrols a new token as a new identity. An identity disabled for inactivity
([4.6](#46-certificate-management)) is handled the same way.

**R9.** "Ukrainian national cryptography".
All end-to-end operations use DSTU algorithms. The message envelope follows the UA RFC 5652 profile.

**R10.** "Certified token".
We start with only DIAMOND 2000 tokens with a valid SSSCIP expert conclusion. The current conclusion (No. 04-702/VS1) is
valid until 27.07.2027 and must be renewed or replaced before then.

**R11.** "Audit".
Every component records its security-relevant events to an audit log independent of it.

# 2. Cryptography standards and protocols

## 2.1 UA standards register

Based on:

- List 687 – the list of standards permitted in cryptographic protection tools (SSSCIP Order No. 687 of 27.10.2020,
  edition of 01.07.2025).

| Standard                            | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Origin               |
|-------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------|
| DSTU 4145-2002                      | Declares that a digital signature must leverage elliptic curves over $GF(2^m)$ and a binary Weierstrass equation. Also defines recommended curve parameters and binary encoding. Also defines a digital signature scheme on elliptic curves over $GF(2^m)$ of the discrete-logarithm (ElGamal-type) family.                                                                                                                                                                                                                   | UA                   |
| DSTU 7564:2014                      | Hash function "Kupyna". The standard allows generating hashes of length $8\dots512$ bits with step $8$. The recommended modes are: Kupyna-256, Kupyna-384 and Kupyna-512. Inherits and extends the Grøstl hash function construction. Most notably, some of the round constants are added with a modular addition instead of XOR.                                                                                                                                                                                             | UA                   |
| DSTU 7624:2014                      | Block cipher "Kalyna". Based on AES, it defines 5 combinations of parameters Kalyna-block/key/rounds: 128/128/10, 128/256/14, 256/256/14, 256/512/18, 512/512/18. Also defines 10 modes of operation, two of them (GCM and CCM) allow AEAD. To follow UA RFC 5652 we will use CFB (Cipher Feedback) mode of operation for message encryption ([5.6.2](#562-envelopeddata)). Differs from AES by adding more block size variants, more S-boxes, number of rounds, modular addition instead of XOR in some places.              | UA                   |
| UA RFC 5652 profile (Order No. 687) | National standard for CMS (Cryptographic Message Syntax). Defines `SignedData` (signing message), `EnvelopedData` (encryption message), `EncryptedData`, etc. Declares that encryption of `EnvelopedData` must leverage Kalyna-256/256 in CFB or OFB mode. Also declares that for each message, a fresh random CEK (Content Encryption Key) must be generated and used to encrypt this message. Then, using ECDH+Kupyna KDF a KEK (Key Encryption Key) must be generated and used to encrypt CEK ([5.9](#59-key-derivation)). | RFC 5652             |
| DSTU ISO/IEC 11770-3:2023           | Declares ISO/IEC 11770-3:2021 as a national standard for key agreement (basis of the ECDH shared secret and the KDF).                                                                                                                                                                                                                                                                                                                                                                                                         | ISO/IEC 11770-3:2021 |
| DSTU ISO/IEC 9798-3:2021            | Defines how two entities should verify the ownership of public keys provided in X.509 certificates. It is a challenge-response system. Declares mechanisms for mutual authentication, unilateral authentication, with and without TTP (Trusted Third Party). We leverage two-pass unilateral authentication ([5.5](#55-authentication)).                                                                                                                                                                                      | ISO/IEC 9798-3:2019  |
| DSTU ISO/IEC 18031:2015             | Specifies how cryptographically secure random numbers have to be generated. Some of them were excluded in ISO/IEC 18031:2025. The remaining methods: Hash_DRBG (hash function based), HMAC_DRBG (HMAC function based), CTR_DRBG (CTR-mode cipher based), and OFB_DRBG (OFB-mode cipher based).                                                                                                                                                                                                                                | ISO/IEC 18031:2011   |

## 2.2 Other standards

| Standard                                                            | Subject                                                                                        | Used for                                                                       |
|---------------------------------------------------------------------|------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|
| PKCS #11 v3.2 (OASIS) + sisp11 extensions (`pkcs11t-ua.h`)          | Token API                                                                                      | All token operations ([5.2](#52-token-interface-pkcs-11))                      |
| RFC 9846                                                            | TLS 1.3, including exporters (§7.5)                                                            | Transport                                                                      |
| PKCS #10 (RFC 2986)                                                 | CSR for the signature key                                                                      | Request for `Cert_sig` ([5.3.4](#534-pkidata-with-the-certification-requests)) |
| CMC (RFC 5272, RFC 6402)                                            | Certificate management over CMS                                                                | The enrolment exchange ([5.3](#53-enrolment))                                  |
| CRMF (RFC 4211)                                                     | Certificate request message                                                                    | Request for `Cert_enc` ([5.3.4](#534-pkidata-with-the-certification-requests)) |
| DSTU ISO/IEC 9594-8:2021 (ISO/IEC 9594-8:2020)                      | Declares the X.509 (v3) DER-encoded certificate ASN.1 structure                                | `Cert_sig`, `Cert_enc`, `CA_root` ([4.2](#42-certificate-profile))             |
| DSTU ETSI EN 319 412-1:2021, DSTU ETSI EN 319 412-2:2021 (RFC 5280) | Defines X.509 certificate profiles: overview and common data structures, fields and extensions | Certificate profile ([4.2](#42-certificate-profile))                           |

The two DSTU certificate standards come from CMU 764, the requirements for trust service providers (Cabinet of
Ministers Resolution No. 764 of 28.06.2024). CMU 764 excludes systems used only inside one
organization, so it does not bind this system. Following these standards is our own choice.

# 3. Entities

| Entity                | Role                                                                                                                                                                                                                                                                                                                                        | Trust                                                                                                                    |
|-----------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| User (and client app) | The person and the app on Windows / Android that drives their token: enrols it ([5.3](#53-enrolment)), composes, hashes, encrypts and decrypts with host-held keys, validates certificates, talks to the server ([5.7](#57-sending-protocol), [5.8](#58-receiving-protocol))                                                                | Trusted for their own messages; the app is trusted while in use                                                          |
| User's token          | DIAMOND 2000 holding `SK_sig` and `SK_enc`; performs signing, DH, KDF and key wrapping ([5.2](#52-token-interface-pkcs-11))                                                                                                                                                                                                                 | Trusted to keep the keys and to run the DSTU algorithms correctly                                                        |
| CA (and client app)   | The operator and the app that verifies the person, initializes tokens, invites users and approves their enrolment ([5.3](#53-enrolment)), issues certificates and CRLs ([5.4](#54-revocation))                                                                                                                                              | Trusted for identity binding; the app is trusted while it invites and issues                                             |
| CA's token            | DIAMOND 2000 holding the CA key; signs invitations, certificates, CMC responses and CRLs, and encrypts the proof-of-possession challenge to the user ([5.3.5](#535-pkiresponse-with-the-challenge)); used only on the CA machine ([4.5](#45-ca))                                                                                            | Trusted root                                                                                                             |
| Server                | One central service with three functions: **mailbox** (authenticates users ([5.5](#55-authentication)), stores and routes ciphertext, enforces TTL), **directory** (keeps the set of active certificates; a certificate is valid only while it is listed, [4.6](#46-certificate-management)) and **enrolment relay** ([5.3](#53-enrolment)) | Untrusted for content and for certificate authenticity; trusted for availability, deletion, directory exactness and time |

## 3.1 Trust assumptions

### 3.1.1 User (and client app)

**Trusted for**:

- The user is identified by their token (R2) and is trusted to keep their PIN
  secret and to plug the token only into a device they trust;
- Keeping the one-time enrolment code secret until the enrolment ends ([5.3.2](#532-invite));
- Generating the key pairs on their own token with the correct templates
  ([5.2.3](#523-generate-new-key-pair-generatekeypairusage), [5.3.4](#534-pkidata-with-the-certification-requests));
- Performing cryptographic operations, including: hashing, payload encryption and decryption with CEK, blobs encryption
  and decryption;
- DER parsing and validation ([5.8](#58-receiving-protocol));
- Certificate path validation to the pinned `CA_root` ([4.5](#45-ca)) and signature verification;
- Generating half of the randomness combiner ([5.7](#57-sending-protocol));
- Wiping secrets after use;
- Knowing the server's TLS certificate in advance ([5.5](#55-authentication));
- Applying the time offset learned from the server ([5.1.1](#511-time)).

**Not trusted for**:

- Storing persistent secrets and local copies of the messages.

**If compromised**:

- The attacker reads every message processed while the compromise lasts, learns the PIN as typed, and
  can drive the token while it is plugged in and logged in. The private keys themselves stay in the token (R3).

### 3.1.2 User's token

**Trusted for**:

- Generating secrets (`SK_sig` and `SK_enc`) inside the token and never releasing them
  (R3, [5.2.3](#523-generate-new-key-pair-generatekeypairusage));
- Generating randomness alone for the ephemeral key `e` ([5.2.4](#524-generate-new-ephemeral-key-generateephemeral)) and
  the DSTU 4145 signature nonce ([5.2.8](#528-sign-message-signhash));
- Rejecting invalid EC points and other invalid input;
- The correctness of its DSTU implementations, backed by the SSSCIP expert conclusion (R10).

**Not trusted for**:

- Knowing where its secret keys came from;
- Knowing the content it signs.

**If compromised**:

- The attacker reads the user's mailbox and signs as the user until the certificates are removed from the
  directory ([5.4](#54-revocation)).
- Key loss is not recovered (R8).

### 3.1.3 CA (and client app)

**Trusted for**:

- Issuing certificates only for the identity verified with the one-time enrolment code ([5.3](#53-enrolment));
- Binding the identity and its pair of keys to the one `UserID`;
- Holding a security-officer PIN of every token ([5.2.2](#522-initialize-new-token-inittoken)), which allows
  re-initializing or unblocking a token;
- Holding the user's PIN, as the person types it during `InitToken`, only for that call and never storing
  it ([5.2.2](#522-initialize-new-token-inittoken));
- Generating each one-time enrolment code, handing it to the person only, and keeping it
  secret ([5.3.2](#532-invite));
- Revoking keys ([5.4](#54-revocation)).

**Not trusted for**:

- Message content, which it never holds the keys for;
- User private keys, which it never generates or sees ([5.3](#53-enrolment)).

**If compromised**:

- The attacker can enrol a false identity under any display name, learn user PINs as typed and one-time codes, use a
  code to enrol keys of their own making in place of the invited user (who then sees the enrolment rejected or taken),
  and unblock a stolen token with its security-officer PIN. Issuing certificates still needs the CA's token. Already
  enrolled keys stay with their users.

### 3.1.4 CA's token

**Trusted for**:

- Being the single root of identity;
- Generating the ephemeral key and wrapping the key that encrypts the proof-of-possession challenge
  ([5.3.5](#535-pkiresponse-with-the-challenge));
- The same trust assumptions as for the user's token ([3.1.2](#312-users-token)).

**Not trusted for**:

- Message content or availability. The CA's token is used only on the CA machine, which is online only while it
  exchanges invitations, enrolments and CRLs with the server ([4.5](#45-ca)).

**If compromised**:

- The attacker can issue certificates for any `UserID`, impersonate any user to senders and recipients, and revoke
  anyone. Because every client holds the root in advance ([4.5](#45-ca)), recovery requires delivering a new `CA_root`
  to every client.

### 3.1.5 Server

**Trusted for**:

- Availability of the mailbox and the directory;
- Storing and deleting (after the TTL) messages together with their attachments ([5.7](#57-sending-protocol));
- Keeping the directory exact, including removing revoked and expired certificates and disabling users inactive for
  longer than `T_inactive` ([4.6](#46-certificate-management));
- Authenticating every user before accepting a submission, issuing fresh nonces and session tokens, and refusing
  requests without a valid token ([5.5](#55-authentication));
- Ending sessions at logout, expiry, inactivity and revocation, and putting a `UserID` in cooldown after repeated
  failed authentications ([5.5.1](#551-session-end), [5.5.2](#552-failed-authentications));
- Rejecting a second submission of a `messageId` within `T_dup` ([5.7](#57-sending-protocol));
- Rejecting a submission whose recipient key entries do not match `recipients` ([5.7](#57-sending-protocol));
- Accepting one enrolment per registered, unexpired invitation and relaying its CMC requests and responses between the
  user and the CA ([5.3](#53-enrolment));
- Exposing the TLS endpoint the client knows in advance ([5.5](#55-authentication));
- Time ([5.1.1](#511-time));
- Non-disclosure of messages metadata to third-parties and non-recipients.

**Not trusted for**:

- Confidentiality, integrity or authorship of messages, which are protected end to end
  ([5.6.3](#563-signeddata));
- Authenticity of certificates, which clients verify against the pinned CA;
- The enrolment exchange: the request is bound to the one-time code, which the server never learns, and the
  invitation and the responses carry the CA signature ([5.3](#53-enrolment)).

**If compromised**:

- The attacker reads all metadata, withholds or delays messages and enrolments, keeps a revoked certificate listed,
  re-delivers a stored message to its recipients, and shifts the clock used for the TTL and skew checks within the
  bounds the clients accept. Message content and authorship stay protected.

# 4. Public Key Infrastructure

## 4.1 Keys

Each user has two persistent key pairs on their token, generated by the user's app at enrolment
([5.2.3](#523-generate-new-key-pair-generatekeypairusage), [5.3.4](#534-pkidata-with-the-certification-requests)):

| Key      | Token attributes (PKCS #11)             | X.509 keyUsage     | Used for                                                                                                                           |
|----------|-----------------------------------------|--------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `SK_sig` | `CKA_SIGN = TRUE`, `CKA_DERIVE = FALSE` | `digitalSignature` | Server authentication ([5.5](#55-authentication)), message signatures ([5.6.3](#563-signeddata)), enrolment ([5.3](#53-enrolment)) |
| `SK_enc` | `CKA_DERIVE = TRUE`, `CKA_SIGN = FALSE` | `keyAgreement`     | Receiving encrypted messages ([5.8](#58-receiving-protocol))                                                                       |

Both private keys: `CKA_TOKEN = TRUE`, `CKA_PRIVATE = TRUE`, `CKA_SENSITIVE = TRUE`, `CKA_EXTRACTABLE = FALSE`,
`CKA_DECRYPT = FALSE`, `CKA_UNWRAP = FALSE`. `CKA_ID` of each key, its public key, and its certificate is the
certificate's Subject Key Identifier (SKI, [4.3](#43-subject-key-identifier-ski)).

## 4.2 Certificate profile

Certificates follow DSTU ISO/IEC 9594-8:2021 (X.509) and DSTU ETSI EN 319 412-1/-2:2021
([2.2](#22-other-standards)): every field and extension complies with RFC 5280, restricted further as below. Clients
and server MUST reject certificates that deviate from this profile.

```asn1
Certificate ::= SEQUENCE {
  tbsCertificate      TBSCertificate,        -- the signed part
  signatureAlgorithm  AlgorithmIdentifier,   -- = tbsCertificate.signature
  signatureValue      BIT STRING }           -- CA signature

TBSCertificate ::= SEQUENCE {
  version          [0] EXPLICIT INTEGER,     -- v3
  serialNumber     INTEGER,
  signature        AlgorithmIdentifier,
  issuer           Name,
  validity         Validity,                 -- { notBefore, notAfter }
  subject          Name,
  subjectPublicKeyInfo SubjectPublicKeyInfo,
  extensions       [3] EXPLICIT Extensions }
```

| Field                                                                                 | User `SK_sig` cert (`Cert_sig`)                                                                                                                                                                                         | User `SK_enc` cert (`Cert_enc`)                                                                                                                                                                                         | CA cert (`CA_root`)                                                                                                                                                                                                     |
|---------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| version                                                                               | v3                                                                                                                                                                                                                      | v3                                                                                                                                                                                                                      | v3                                                                                                                                                                                                                      |
| serialNumber                                                                          | 128-bit random                                                                                                                                                                                                          | 128-bit random                                                                                                                                                                                                          | 128-bit random                                                                                                                                                                                                          |
| signature                                                                             | `Dstu4145WithDstu7564(256)pb`                                                                                                                                                                                           | `Dstu4145WithDstu7564(256)pb`                                                                                                                                                                                           | `Dstu4145WithDstu7564(256)pb`                                                                                                                                                                                           |
| subject ([4.4](#44-userid))                                                           | `UID=<UserID base32>, CN=<display name>`                                                                                                                                                                                | `UID=<UserID base32>, CN=<display name>`                                                                                                                                                                                | `CN=<org> Mail CA`                                                                                                                                                                                                      |
| subjectPublicKeyInfo                                                                  | Alg: `Dstu4145WithDstu7564(256)pb`<br><br>Param: `DSTU4145Params { namedCurve 1.2.804.2.1.1.1.1.3.1.1.2.6 }`, no `dke`<br><br>Key: OCTET STRING with the compressed point, little-endian ([5.12.6](#5126-byte-layouts)) | Alg: `Dstu4145WithDstu7564(256)pb`<br><br>Param: `DSTU4145Params { namedCurve 1.2.804.2.1.1.1.1.3.1.1.2.6 }`, no `dke`<br><br>Key: OCTET STRING with the compressed point, little-endian ([5.12.6](#5126-byte-layouts)) | Alg: `Dstu4145WithDstu7564(256)pb`<br><br>Param: `DSTU4145Params { namedCurve 1.2.804.2.1.1.1.1.3.1.1.2.6 }`, no `dke`<br><br>Key: OCTET STRING with the compressed point, little-endian ([5.12.6](#5126-byte-layouts)) |
| validity                                                                              | `validityDays` of the invitation ([5.3.2](#532-invite))                                                                                                                                                                 | `validityDays` of the invitation ([5.3.2](#532-invite))                                                                                                                                                                 | ≥ the longest certificate it issues, e.g. 10 years                                                                                                                                                                      |
| basicConstraints                                                                      | `cA = FALSE`                                                                                                                                                                                                            | `cA = FALSE`                                                                                                                                                                                                            | `cA = TRUE, pathLen = 0`                                                                                                                                                                                                |
| keyUsage                                                                              | `digitalSignature`                                                                                                                                                                                                      | `keyAgreement`                                                                                                                                                                                                          | `keyCertSign`, `cRLSign`                                                                                                                                                                                                |
| subjectKeyIdentifier ([4.3](#43-subject-key-identifier-ski)) / authorityKeyIdentifier | Both                                                                                                                                                                                                                    | Both                                                                                                                                                                                                                    | Only SKI                                                                                                                                                                                                                |
| Other extensions                                                                      | none allowed                                                                                                                                                                                                            | none allowed                                                                                                                                                                                                            | none allowed                                                                                                                                                                                                            |

## 4.3 Subject Key Identifier (SKI)

The SKI is a short identifier of a public key, carried in the certificate's `subjectKeyIdentifier` extension
([4.2](#42-certificate-profile); RFC 5280 §4.2.1.2).

```asn1
SubjectKeyIdentifier ::= KeyIdentifier
KeyIdentifier        ::= OCTET STRING
```

The SKI is the Kupyna-256 hash of the content of the `subjectPublicKey` BIT STRING, without the unused-bits byte. That
content is already the DER OCTET STRING that holds the compressed point ([4.2](#42-certificate-profile),
[5.12.6](#5126-byte-layouts)). For the m = 257 curve the input is 35 bytes:

```
SKI = Kupyna-256( 04 21 ‖ P )       -- P = the 33-byte compressed point, little-endian
```

## 4.4 UserID

```
UserID = Kupyna-256( DER( SK_sig.subjectPublicKeyInfo ) )
```

32 bytes. Text form: base32, lowercase, no padding. The UserID is permanent for a person; a new token means a new
UserID. The encryption certificate carries the same UserID in its subject ([4.2](#42-certificate-profile)); the CA
signature binds both keys to one identity.

## 4.5 CA

The Certificate Authority key is stored inside a dedicated DIAMOND token and used only on the CA machine. That machine
is offline except while it exchanges enrolment data and CRLs with the server: it registers invitations
([5.3.2](#532-invite)), fetches the CMC requests and posts its responses ([5.3.5](#535-pkiresponse-with-the-challenge),
[5.3.7](#537-pkiresponse-with-the-certificates)), lists issued pairs, and uploads Certificate Revocation Lists
(CRLs, [5.4](#54-revocation)). The CA key signs only certificates, invitations, CMC responses and CRLs. Clients pin the
CA root certificate `CA_root` (the app knows it in advance, as it knows the server's TLS
certificate ([5.5](#55-authentication)), and never takes it from the server).

## 4.6 Certificate management

The server maps `UserID` ([4.4](#44-userid)) to a triple `Cert_sig`, `Cert_enc` ([4.2](#42-certificate-profile)), and
display name. The certificate is valid if and only if it is signed by the CA, is within its validity period, and known
to the server. The CA lists a pair when it issues it, after the proof of possession and before the user receives it
([5.3.7](#537-pkiresponse-with-the-certificates)). A pair that was never listed is never valid. Certificate
revocation is removal of the certificate from the server by sending a signed CRL to the server
([5.4](#54-revocation)). Only the CA can revoke certificates. The server is trusted to store a valid set of
certificates. Clients take certificates and their presence from the directory over the authenticated session
([5.5](#55-authentication)).

The server records when each user last authenticated ([5.5](#55-authentication)); the listing of the pair counts as the
first authentication. A user who has not authenticated for longer than `T_inactive` ([5.12.1](#5121-sizes-and-times))
becomes disabled: the directory no longer returns the pair, the user is not a valid recipient, and the server refuses
the user's challenges and session tokens. A disabled identity is never enabled again and the CA revokes the old pair
([5.4](#54-revocation)). As after key loss, the user enrols again through the CA and receives a new identity and
`UserID`.

The CA operator reviews the list of issued users every quarter and revokes the users who no longer need access
([5.4](#54-revocation)).

An expired certificate is not valid: the directory does not return it, the sender does not encrypt to it, and a message
whose `Cert_sig` is expired at the time of the check fails check 5 ([5.8.1](#581-verification-order)). The same holds
for `CA_root` ([4.5](#45-ca)). Renewal of user certificates and rotation of `CA_root` are implementation matters and
are outside this document.

# 5. Cryptographic Protocols

This section specifies the cryptographic protocol only. Server API, transport binding, storage, and limits are out of
scope.

## 5.1 Overview

```mermaid
flowchart LR
    subgraph DEV["User device (Windows / Android)"]
        T_U["DIAMOND 2000 token"] -- " PKCS #11 (sisp11) " --- C["Client"]
    end

    C -- " TLS 1.3 " --> S["Server<br/>mailbox · certificate directory · enrolment relay"]

    subgraph ADMN["CA device (Windows / Android)"]
        T_CA["DIAMOND 2000 token"] -- " PKCS #11 (sisp11) " --- CA["CA"]
    end

    C -- " CMC requests " --> S
    CA -- " invitations, CMC responses, user certificates, CRLs " --> S
```

### 5.1.1 Time

All time checks use a clock synchronized with the server (the client keeps an offset obtained during authentication,
[5.5](#55-authentication)). All times are UTC. The client refuses an offset larger than the maximum of
[5.12.1](#5121-sizes-and-times).

## 5.2 Token interface (PKCS #11)

The client talks to the token only through the PKCS #11 calls below (PKCS #11 v3.2, sisp11 v1.12; vendor constants in
[5.12.5](#5125-pkcs-11-constants-sisp11-v112-pkcs11t-uah)). The code is C11 and compiles against the sisp11 headers
(`pkcs11.h`, which includes `pkcs11t-ua.h`).

Error handling is omitted from the listings: every call returns `CK_RV` (the return code of type `CK_ULONG`), and
anything other than `CKR_OK` aborts the operation.

PKCS #11 naming of parameters: a `p` prefix is a pointer, `ph` a pointer to a handle, `pul` a pointer to a `CK_ULONG`.
Output parameters are passed as the address of a local variable (`&hSession`); arrays are passed by name (`slots`).

```c
#include <stddef.h>
#include <string.h>
#include "pkcs11.h"                       /* sisp11: pkcs11t.h + pkcs11t-ua.h + pkcs11t-sis.h */

/* 
Attributes that we will use. `CK_ATTRIBUTE` stores a pointer to its value, 
so every attribute value must live in a variable.
 */
static CK_BBOOL yes = CK_TRUE;
static CK_BBOOL no  = CK_FALSE;

static CK_OBJECT_CLASS     clsPublic      = CKO_PUBLIC_KEY;
static CK_OBJECT_CLASS     clsPrivate     = CKO_PRIVATE_KEY;
static CK_OBJECT_CLASS     clsSecret      = CKO_SECRET_KEY;
static CK_OBJECT_CLASS     clsCertificate = CKO_CERTIFICATE;
static CK_KEY_TYPE         ktDstu4145     = CKK_DSTU4145;
static CK_KEY_TYPE         ktKalyna256    = CKK_KALYNA_BLOCK256;
static CK_CERTIFICATE_TYPE ctX509         = CKC_X_509;
static CK_ULONG            kekLen         = 32;

/* DER OID 1.2.804.2.1.1.1.1.3.1.1.2.6: DSTU 4145 curve m = 257, polynomial basis (5.12.2) */
static CK_BYTE EC_PARAMS[] = { 0x06, 0x0D, 0x2A, 0x86, 0x24, 0x02, 0x01, 0x01,
                               0x01, 0x01, 0x03, 0x01, 0x01, 0x02, 0x06 };
                               
/*Human-readable names for vendor tools*/                               
static CK_UTF8CHAR LABEL_SIG[] = "mail-sig";
static CK_UTF8CHAR LABEL_ENC[] = "mail-enc";
static CK_UTF8CHAR LABEL_EPH[] = "mail-eph";
#define LABEL_LEN (sizeof(LABEL_SIG) - 1)

/*DSTU 4145 key generation; no mechanism parameters, the curve comes from `CKA_EC_PARAMS`*/
static CK_MECHANISM MECH_KEYGEN = { CKM_DSTU4145_KEY_PAIR_GEN, NULL_PTR, 0 };

/*DSTU 4145 signature of a ready 32-byte hash: the client hashes with the same Kupyna-256 code it verifies with*/
static CK_MECHANISM MECH_SIGN   = { CKM_DSTU4145,              NULL_PTR, 0 };

/*`Dstu7624Wrap`; no parameters, because the UA RFC 5652 profile requires `NULL` parameters inside `EnvelopedData`*/
static CK_MECHANISM MECH_WRAP   = { CKM_KALYNA_WRAP,           NULL_PTR, 0 };

/*Custom enums for simplicity */
enum { USAGE_SIG, USAGE_ENC };
enum { ROLE_WRAP, ROLE_UNWRAP };
```

### 5.2.1 Session

First – load and start sisp11. Expect `CKR_OK`.

**`C_Initialize`**

```c
CK_C_INITIALIZE_ARGS initArgs = { NULL_PTR, NULL_PTR, NULL_PTR, NULL_PTR, CKF_OS_LOCKING_OK, NULL_PTR };
rv = C_Initialize(&initArgs);
```

The `&initArgs`: no own mutex callbacks (`NULL_PTR` × 4) and `CKF_OS_LOCKING_OK`, because the client calls the token
from several threads (UI and background fetch); `pReserved = NULL_PTR` as required.

Next, we search for the inserted token. Expect `CKR_OK` and `slotCount == 1`. Zero, two, or `CKR_BUFFER_TOO_SMALL`
(three or more) is an error, so the client never picks the wrong token.

**`C_GetSlotList`**

```c
CK_SLOT_ID slots[2];
CK_ULONG   slotCount = COUNT(slots);
rv = C_GetSlotList(CK_TRUE, slots, &slotCount);
```

The `CK_TRUE` argument – only slots with a token present. The `slots` is the output array, room for 2 so that a second
token is detected. The `&slotCount` is the array size on input and the number of slots on output.

Next, we open a session to the token. Expect `CKR_OK` and a session handle.

**`C_OpenSession`**

```c
CK_SESSION_HANDLE hSession;
rv = C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession);
```

The `slots[0]` argument represents the single slot we found before. `CKF_SERIAL_SESSION` is mandatory in PKCS #11.
`CKF_RW_SESSION` is needed even for normal work: sending stores the ephemeral pair as token objects
([5.2.4](#524-generate-new-ephemeral-key-generateephemeral)). The `NULL_PTR`, `NULL_PTR`: no application pointer and no
notification callback. The `&hSession` receives the session handle used by every later call.

After we have obtained the session in `hSession`, we have to unlock the private keys with the PIN. Expect `CKR_OK`;
`CKR_PIN_INCORRECT` / `CKR_PIN_LOCKED` are shown to the user.

**`C_Login`**

```c
rv = C_Login(hSession, CKU_USER, pin, pinLen);
```

`CKU_USER` is a normal user role. The `pin`, `pinLen` represent the PIN typed by the user (`CK_UTF8CHAR_PTR`,
`CK_ULONG`). Entered once per session, wiped from memory right after the call, never stored.

After finishing, we lock the keys, end the session (all session objects are destroyed with it), and unload sisp11.
Expect `CKR_OK`.

**`C_Logout`, `C_CloseSession`, `C_Finalize`**

```c
rv = C_Logout(hSession);
rv = C_CloseSession(hSession);
rv = C_Finalize(NULL_PTR);
```

The `NULL_PTR` argument of `C_Finalize` is the required value of `pReserved`.

### 5.2.2 Initialize new token `InitToken`

The DIAMOND 2000 arrives with its security-officer account initialized by the manufacturer, once for the token's life,
so `C_InitToken` is not used: the token refuses it (`CKR_DEVICE_ERROR`). Initializing a token here means taking it over:
replacing the security-officer (SO) PIN and setting a new user PIN, which wipes everything the user had on it.

First, we open a read-write session and log in as the security officer with the SO PIN in force, the manufacturer's on
a new token. Expect `CKR_OK` for both calls.

**`C_OpenSession`, `C_Login`**

```c
rv = C_OpenSession(slotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession);
rv = C_Login(hSession, CKU_SO, soPin, soPinLen);
```

`CKF_RW_SESSION` is needed to change the PINs. `CKU_SO` is the security-officer role.

Next, we replace the SO PIN with one chosen and kept by the CA. Expect `CKR_OK`.

**`C_SetPIN`**

```c
rv = C_SetPIN(hSession, soPin, soPinLen, newSoPin, newSoPinLen);
```

Next, we set the user PIN. Expect `CKR_OK`. The token removes every object the user had (keys, certificates, data) and
frees their memory, as checked on a DIAMOND 2000 with firmware 8.5.

**`C_InitPIN`**

```c
rv = C_InitPIN(hSession, userPin, userPinLen);
```

The `userPin`, `userPinLen` are typed by the user on the CA workstation. The CA app holds them only for this call and
never stores them ([3.1.3](#313-ca-and-client-app)).

The security officer may create no objects on this token (`CKR_DEVICE_ERROR`), so everything enrolment stores is
written as the user, by the user's app ([5.3.4](#534-pkidata-with-the-certification-requests)). Any failure here is
handled by starting again from this section.

Finally, we end the security-officer login.

**`C_Logout`**

```c
rv = C_Logout(hSession);
```

No keys are generated here. The user's app later logs in as the user (`C_Login(hSession, CKU_USER, …)`) and generates
them ([5.2.3](#523-generate-new-key-pair-generatekeypairusage), [5.3.4](#534-pkidata-with-the-certification-requests)).

### 5.2.3 Generate new key pair `GenerateKeyPair(usage)`

First, we generate `SK_sig` or `SK_enc` inside the token. Expect `CKR_OK` and two persistent object handles.

**`C_GenerateKeyPair`**

```c
CK_BBOOL isSig = (usage == USAGE_SIG) ? CK_TRUE : CK_FALSE;
CK_BBOOL isEnc = (usage == USAGE_ENC) ? CK_TRUE : CK_FALSE;
CK_UTF8CHAR_PTR label = (usage == USAGE_SIG) ? LABEL_SIG : LABEL_ENC;

CK_ATTRIBUTE publicTemplate[] = {
    { CKA_CLASS,     &clsPublic,  sizeof(clsPublic)  },
    { CKA_KEY_TYPE,  &ktDstu4145, sizeof(ktDstu4145) },
    { CKA_TOKEN,     &yes,        sizeof(yes)        },
    { CKA_PRIVATE,   &no,         sizeof(no)         },
    { CKA_EC_PARAMS, EC_PARAMS,   sizeof(EC_PARAMS)  },
    { CKA_VERIFY,    &isSig,      sizeof(isSig)      },
    { CKA_DERIVE,    &no,         sizeof(no)         },
    { CKA_ENCRYPT,   &no,         sizeof(no)         },
    { CKA_WRAP,      &no,         sizeof(no)         },
    { CKA_LABEL,     label,       LABEL_LEN          },
};

CK_ATTRIBUTE privateTemplate[] = {
    { CKA_CLASS,       &clsPrivate, sizeof(clsPrivate) },
    { CKA_KEY_TYPE,    &ktDstu4145, sizeof(ktDstu4145) },
    { CKA_TOKEN,       &yes,        sizeof(yes)        },
    { CKA_PRIVATE,     &yes,        sizeof(yes)        },
    { CKA_SENSITIVE,   &yes,        sizeof(yes)        },
    { CKA_EXTRACTABLE, &no,         sizeof(no)         },
    { CKA_SIGN,        &isSig,      sizeof(isSig)      },
    { CKA_DERIVE,      &isEnc,      sizeof(isEnc)      },
    { CKA_DECRYPT,     &no,         sizeof(no)         },
    { CKA_UNWRAP,      &no,         sizeof(no)         },
    { CKA_LABEL,       label,       LABEL_LEN          },
};

CK_OBJECT_HANDLE hPublicKey, hPrivateKey;
rv = C_GenerateKeyPair(hSession, &MECH_KEYGEN,
                       publicTemplate, 10,
                       privateTemplate, 11,
                       &hPublicKey, &hPrivateKey);
```

The `usage` selects the key: `USAGE_SIG` gives a sign-only key, `USAGE_ENC` a derive-only key, so the token itself
enforces key separation. The `&MECH_KEYGEN` argument is DSTU 4145 key generation. The `publicTemplate`,
`privateTemplate` are the attributes, and 10, 11 are their lengths. The `&hPublicKey`, `&hPrivateKey` receive the two
persistent objects (`CK_OBJECT_HANDLE`).

Next, we label both keys with the SKI ([4.3](#43-subject-key-identifier-ski)), so that `FindKey`
([5.2.5](#525-search-for-the-key-findkeykeyclass-id)) can find them later. Expect `CKR_OK` for both calls.

**`C_SetAttributeValue`**

```c
CK_ATTRIBUTE idAttribute = { CKA_ID, ski, 32 };
rv = C_SetAttributeValue(hSession, hPublicKey,  &idAttribute, 1);
rv = C_SetAttributeValue(hSession, hPrivateKey, &idAttribute, 1);
```

The `ski` is the 32-byte SKI, computed by the client from `PublicPoint(hPublicKey)` after generation; that is why it
cannot be part of the generation template. The `&idAttribute`, `1` are one attribute to set.

### 5.2.4 Generate new ephemeral key `GenerateEphemeral`

We generate a fresh key pair `(e, E)` per message. Expect `CKR_OK` and two object handles.

**`C_GenerateKeyPair`**

```c
CK_ATTRIBUTE publicTemplate[] = {
    { CKA_CLASS,     &clsPublic,  sizeof(clsPublic)  },
    { CKA_KEY_TYPE,  &ktDstu4145, sizeof(ktDstu4145) },
    { CKA_TOKEN,     &yes,        sizeof(yes)        },
    { CKA_EC_PARAMS, EC_PARAMS,   sizeof(EC_PARAMS)  },
    { CKA_VERIFY,    &no,         sizeof(no)         },
    { CKA_DERIVE,    &no,         sizeof(no)         },
    { CKA_LABEL,     LABEL_EPH,   LABEL_LEN          },
};
CK_ATTRIBUTE privateTemplate[] = {
    { CKA_CLASS,       &clsPrivate, sizeof(clsPrivate) },
    { CKA_KEY_TYPE,    &ktDstu4145, sizeof(ktDstu4145) },
    { CKA_TOKEN,       &yes,        sizeof(yes)        },
    { CKA_PRIVATE,     &yes,        sizeof(yes)        },
    { CKA_SENSITIVE,   &yes,        sizeof(yes)        },
    { CKA_EXTRACTABLE, &no,         sizeof(no)         },
    { CKA_SIGN,        &no,         sizeof(no)         },
    { CKA_DERIVE,      &yes,        sizeof(yes)        },
    { CKA_LABEL,       LABEL_EPH,   LABEL_LEN          },
};
CK_OBJECT_HANDLE hEphPublic, hEphPrivate;
rv = C_GenerateKeyPair(hSession, &MECH_KEYGEN,
                       publicTemplate, COUNT(publicTemplate),
                       privateTemplate, COUNT(privateTemplate),
                       &hEphPublic, &hEphPrivate);
```

The call differs from `GenerateKeyPair` ([5.2.3](#523-generate-new-key-pair-generatekeypairusage)) only in the
templates: the private key may only derive, and both keys carry `LABEL_EPH`. The token refuses session key pairs
(`CKA_TOKEN = no` gives `CKR_TEMPLATE_INCONSISTENT`), so the pair is stored and then destroyed
([5.2.7](#527-destroy-key-object-destroyhobject)) right after the last KEK is derived, on every path. A failed destroy
is an error, since a kept `e` would undo the per-message key. An interrupted send (the token pulled, the client
stopped) can still leave one, so the client destroys every `LABEL_EPH` object when it opens the token.

### 5.2.5 Search for the key `FindKey(keyClass, id)`

First, we start a search for one persistent key. Expect `CKR_OK`.

**`C_FindObjectsInit`**

```c
CK_ATTRIBUTE findTemplate[] = {
    { CKA_CLASS,    &keyClass,   sizeof(keyClass)   },
    { CKA_KEY_TYPE, &ktDstu4145, sizeof(ktDstu4145) },
    { CKA_TOKEN,    &yes,        sizeof(yes)        },
    { CKA_ID,       id,          32                 },
};
rv = C_FindObjectsInit(hSession, findTemplate, COUNT(findTemplate));
```

The `keyClass` is `CKO_PRIVATE_KEY` or `CKO_PUBLIC_KEY` (`CK_OBJECT_CLASS`). The `id` is the SKI
([4.3](#43-subject-key-identifier-ski)) of `Cert_sig` or `Cert_enc`.

Next, we get the matches. Expect `CKR_OK` and `foundCount == 1`; any other count rejects the token. The key handle is
then `found[0]`.

**`C_FindObjects`**

```c
CK_OBJECT_HANDLE found[2];
CK_ULONG         foundCount = 0;
rv = C_FindObjects(hSession, found, COUNT(found), &foundCount);
```

The `found`, `COUNT(found)` give room for 2, so a duplicate is detected. The `&foundCount` receives the number of keys
found.

Finally, we end the search: PKCS #11 allows only one search per session at a time. Expect `CKR_OK`.

**`C_FindObjectsFinal`**

```c
rv = C_FindObjectsFinal(hSession);
```

### 5.2.6 Get public key by object `PublicPoint(hPublicKey)`

We read the public point of a key. Expect `CKR_OK`; `pointAttribute.ulValueLen` then holds the length of the point in
the token's format, which the client converts to the wire format ([4.2](#42-certificate-profile)).

**`C_GetAttributeValue`**

```c
CK_BYTE      point[128];
CK_ATTRIBUTE pointAttribute = { CKA_EC_POINT, point, sizeof(point) };
rv = C_GetAttributeValue(hSession, hPublicKey, &pointAttribute, 1);
```

The `hPublicKey` comes from `GenerateKeyPair` ([5.2.3](#523-generate-new-key-pair-generatekeypairusage)),
`GenerateEphemeral` ([5.2.4](#524-generate-new-ephemeral-key-generateephemeral)), or `FindKey`
([5.2.5](#525-search-for-the-key-findkeykeyclass-id)). The `point` buffer of 128 bytes is larger than any DSTU 4145
point of m = 257 in any encoding, so `CKR_BUFFER_TOO_SMALL` would mean an unexpected format.

### 5.2.7 Destroy key (object) `Destroy(hObject)`

We remove a per-message object (ephemeral key pair, KEK, CEK) right after use, instead of waiting for the session to
close. The user's app also removes both persistent key pairs when its enrolment fails
([5.3.7](#537-pkiresponse-with-the-certificates)). Expect `CKR_OK`.

**`C_DestroyObject`**

```c
rv = C_DestroyObject(hSession, hObject);
```

### 5.2.8 Sign message `Sign(hash)`

First, we select the mechanism and the key for the next `C_Sign`. Expect `CKR_OK`.

**`C_SignInit`**

```c
rv = C_SignInit(hSession, &MECH_SIGN, hSkSig);
```

The `hSkSig` is `SK_sig`, found with `FindKey(CKO_PRIVATE_KEY, SKI(Cert_sig))`
([5.2.5](#525-search-for-the-key-findkeykeyclass-id)); it is the only key with `CKA_SIGN = yes` ([4.1](#41-keys)).

Next, we sign the hash. Expect `CKR_OK` and `signatureLen == 64`: the raw DSTU 4145 signature `r` and `s`, 32 bytes each
for n of 256 bits. The client converts the signature to
the signature layout of [5.12.6](#5126-byte-layouts).

**`C_Sign`**

```c
CK_BYTE  signature[128];
CK_ULONG signatureLen = sizeof(signature);
rv = C_Sign(hSession, hash, 32, signature, &signatureLen);
```

The `hash`, `32` are the Kupyna-256 hash computed by the client. The `signature` buffer of 128 bytes is larger than any
expected signature. The `&signatureLen` is the buffer size on input and the signature length on output.

### 5.2.9 Derive key encryption key `DeriveKEK(hPrivate, point, ukm, role)`

We compute the KEK inside the token: cofactor DH, then `Dstu7564kdf` ([5.9](#59-key-derivation)); the shared secret Z
never leaves the token. Expect `CKR_OK` and a KEK handle.

**`C_DeriveKey`**

```c
CK_ECDH1_DERIVE_PARAMS dhParams = { CKD_KUPYNA256_KDF,
                                    ukmLen,   ukm,
                                    pointLen, point };
                                    
CK_MECHANISM mechDerive = { CKM_DSTU4145_ECDH_COFACTOR_DERIVE, &dhParams, sizeof(dhParams) };

CK_BBOOL canWrap   = (role == ROLE_WRAP)   ? CK_TRUE : CK_FALSE;
CK_BBOOL canUnwrap = (role == ROLE_UNWRAP) ? CK_TRUE : CK_FALSE;

CK_ATTRIBUTE kekTemplate[] = {
    { CKA_CLASS,       &clsSecret,   sizeof(clsSecret)   },
    { CKA_KEY_TYPE,    &ktKalyna256, sizeof(ktKalyna256) },
    { CKA_VALUE_LEN,   &kekLen,      sizeof(kekLen)      },
    { CKA_TOKEN,       &no,          sizeof(no)          },
    { CKA_SENSITIVE,   &yes,         sizeof(yes)         },
    { CKA_EXTRACTABLE, &no,          sizeof(no)          },
    { CKA_WRAP,        &canWrap,     sizeof(canWrap)     },
    { CKA_UNWRAP,      &canUnwrap,   sizeof(canUnwrap)   },
    { CKA_ENCRYPT,     &no,          sizeof(no)          },
    { CKA_DECRYPT,     &no,          sizeof(no)          },
};

CK_OBJECT_HANDLE hKek;
rv = C_DeriveKey(hSession, &mechDerive, hPrivate, kekTemplate, COUNT(kekTemplate), &hKek);
```

The `CKM_DSTU4145_ECDH_COFACTOR_DERIVE` mechanism is cofactor DH, matching the OID
`id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme`; it rejects small-subgroup points. In `dhParams`: `CKD_KUPYNA256_KDF` is
the KDF; `ukm`, `ukmLen` are the 64-byte UKM, or `NULL_PTR`, 0 without one. The token builds `DER(SharedInfo)`
([5.9](#59-key-derivation)) itself from the UKM and the fixed `keyInfo` and `suppPubInfo` (5.12.4), so the client passes
only the UKM of the `SharedInfo` it uses; `point`, `pointLen` are the other party's public point in the token's format
(the sender passes the recipient's key from `Cert_enc`, the recipient passes `E` from `originatorKey`,
[OriginatorIdentifierOrKey](#originatoridentifierorkey)). The `hPrivate` is the ephemeral `e` for the sender and
`SK_enc` (from `FindKey`, [5.2.5](#525-search-for-the-key-findkeykeyclass-id)) for the recipient. The `role` is
`ROLE_WRAP` for the sender and `ROLE_UNWRAP` for the recipient, so the KEK gets only the right it needs. The `&hKek`
receives the KEK, a non-extractable session key that is destroyed after use.

The `point` MUST have passed validation ([5.11](#511-public-point-validation)) before the call (the mechanism's own
rejection of small-subgroup points is a second line of defense).

### 5.2.10 Get random bytes `Random(n)`

**`C_GenerateRandom`**

```c
rv = C_GenerateRandom(hSession, out, n);
```

The `out` is the output buffer of `n` bytes (`CK_BYTE_PTR`), and `n` the number of bytes (`CK_ULONG`).

### 5.2.11 Import content encryption key `ImportCEK(cek)`

We put the client-formed CEK on the token, so that the token can wrap it. Expect `CKR_OK` and a session object handle.

**`C_CreateObject`**

```c
CK_ATTRIBUTE cekTemplate[] = {
    { CKA_CLASS,       &clsSecret,   sizeof(clsSecret)   },
    { CKA_KEY_TYPE,    &ktKalyna256, sizeof(ktKalyna256) },
    { CKA_TOKEN,       &no,          sizeof(no)          },
    { CKA_VALUE,       cek,          32                  },
    { CKA_SENSITIVE,   &no,          sizeof(no)          },
    { CKA_EXTRACTABLE, &yes,         sizeof(yes)         },
    { CKA_ENCRYPT,     &no,          sizeof(no)          },
    { CKA_DECRYPT,     &no,          sizeof(no)          },
};

CK_OBJECT_HANDLE hCek;

rv = C_CreateObject(hSession, cekTemplate, 8, &hCek);
```

The `cek` is the 32-byte CEK from, for example, `Random(32)` ([5.2.10](#5210-get-random-bytes-randomn)). The `&hCek`
receives the session object that `WrapCEK` ([5.2.12](#5212-wrap-content-encryption-key-wrapcekhkek-hcek)) takes as
input.

### 5.2.12 Wrap content encryption key `WrapCEK(hKek, hCek)`

We wrap the CEK for one recipient with `Dstu7624Wrap` ([5.10](#510-key-wrap)). Expect `CKR_OK` and
`wrappedLen == 96`; `wrapped` is then the `encryptedKey` of that recipient's `RecipientEncryptedKey`
([RecipientEncryptedKeys](#recipientencryptedkeys)).

**`C_WrapKey`**

```c
CK_BYTE  wrapped[128];
CK_ULONG wrappedLen = sizeof(wrapped);
rv = C_WrapKey(hSession, &MECH_WRAP, hKek, hCek, wrapped, &wrappedLen);
```

The `hKek` comes from `DeriveKEK(/*...*/, ROLE_WRAP)`
([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)), and `hCek` from `ImportCEK`
([5.2.11](#5211-import-content-encryption-key-importcekcek)). The `wrapped` buffer of 128 bytes is larger than the
result. The `&wrappedLen` is the buffer size on input and the length on output.

### 5.2.13 Unwrap content encryption key `UnwrapCEK(hKek, wrapped)`

First, we recover the CEK and let the token check it. Expect `CKR_OK`; `CKR_WRAPPED_KEY_INVALID` (CMAC mismatch,
[5.10](#510-key-wrap)) makes the message REJECTED ([5.8.1](#581-verification-order)).

**`C_UnwrapKey`**

```c
CK_ATTRIBUTE cekTemplate[] = {
    { CKA_CLASS,       &clsSecret,   sizeof(clsSecret)   },
    { CKA_KEY_TYPE,    &ktKalyna256, sizeof(ktKalyna256) },
    { CKA_TOKEN,       &no,          sizeof(no)          },
    { CKA_SENSITIVE,   &no,          sizeof(no)          },
    { CKA_EXTRACTABLE, &yes,         sizeof(yes)         },
    { CKA_ENCRYPT,     &no,          sizeof(no)          },
    { CKA_DECRYPT,     &no,          sizeof(no)          },
};

CK_OBJECT_HANDLE hCek;

rv = C_UnwrapKey(hSession, &MECH_WRAP, hKek, wrapped, wrappedLen,
                 cekTemplate, COUNT(cekTemplate), &hCek);
```

The `hKek` comes from `DeriveKEK(/*...*/, ROLE_UNWRAP)`
([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)). The `wrapped`, `wrappedLen` are the
`encryptedKey` of the recipient's own `RecipientEncryptedKey` ([RecipientEncryptedKeys](#recipientencryptedkeys)), 96
bytes. The `cekTemplate` makes the CEK readable (`CKA_SENSITIVE = no`), because the content is decrypted on the host.
The `&hCek` receives the CEK as a session object.

Next, we read the CEK value. Expect `CKR_OK` and `valueAttribute.ulValueLen == 32`; `cek` is then the key for
Kalyna-256/256-CFB ([EncryptedContentInfo](#encryptedcontentinfo)).

**`C_GetAttributeValue`**

```c
CK_BYTE      cek[32];
CK_ATTRIBUTE valueAttribute = { CKA_VALUE, cek, sizeof(cek) };
rv = C_GetAttributeValue(hSession, hCek, &valueAttribute, 1);
```

### 5.2.14 Save certificate after it was issued `StoreCertificate(usage, cert)`

We keep `Cert_sig` or `Cert_enc` on the token, so that any device can read it. Expect `CKR_OK` and a persistent object
handle.

**`C_CreateObject`**

```c
CK_UTF8CHAR_PTR label = (usage == USAGE_SIG) ? LABEL_SIG : LABEL_ENC;

CK_ATTRIBUTE certTemplate[] = {
    { CKA_CLASS,            &clsCertificate, sizeof(clsCertificate) },
    { CKA_CERTIFICATE_TYPE, &ctX509,         sizeof(ctX509)         },
    { CKA_TOKEN,            &yes,            sizeof(yes)            },
    { CKA_PRIVATE,          &no,             sizeof(no)             },
    { CKA_ID,               ski,             32                     },
    { CKA_LABEL,            label,           LABEL_LEN              },
    { CKA_SUBJECT,          subject,         subjectLen             },
    { CKA_ISSUER,           issuer,          issuerLen              },
    { CKA_SERIAL_NUMBER,    serial,          serialLen              },
    { CKA_VALUE,            cert,            certLen                },
};

CK_OBJECT_HANDLE hCert;
rv = C_CreateObject(hSession, certTemplate, 10, &hCert);
```

The `ski` is the SKI ([4.3](#43-subject-key-identifier-ski)) of the certificate, equal to the `CKA_ID` of its key pair.
The `subject`, `issuer`, `serial` are the DER of the certificate's `subject`, `issuer`, and `serialNumber`, and `cert`,
`certLen` the DER of the whole certificate. The `&hCert` receives the persistent certificate object.

### 5.2.15 Read saved certificates `ReadCertificates`

First, we list all X.509 certificates on the token. Expect `CKR_OK` for the three calls.

**`C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal`**

```c
CK_ATTRIBUTE findTemplate[] = {
    { CKA_CLASS,            &clsCertificate, sizeof(clsCertificate) },
    { CKA_CERTIFICATE_TYPE, &ctX509,         sizeof(ctX509)         },
    { CKA_TOKEN,            &yes,            sizeof(yes)            },
};

rv = C_FindObjectsInit(hSession, findTemplate, COUNT(findTemplate));

CK_OBJECT_HANDLE certs[16];
CK_ULONG         certCount = 0;

rv = C_FindObjects(hSession, certs, COUNT(certs), &certCount);
rv = C_FindObjectsFinal(hSession);
```

The `certs` give room for 16 certificates: a token used for other purposes may hold other certificates too, and
`C_FindObjects` is asked for all of them (`COUNT(certs)`) so that ours are not missed. The `&certCount` receives the
number found; if it equals `COUNT(certs)`, the token holds more and the call is repeated until it returns zero.

Next, for each certificate, we read its identifier and DER. Expect `CKR_OK`; `CKR_BUFFER_TOO_SMALL` means a certificate
larger than any of ours, which is skipped.

**`C_GetAttributeValue`**

```c
CK_BYTE      id[32];
CK_BYTE      der[4096];
CK_ATTRIBUTE certAttributes[] = {
    { CKA_ID,    id,  sizeof(id)  },
    { CKA_VALUE, der, sizeof(der) },
};

rv = C_GetAttributeValue(hSession, certs[i], certAttributes, 2);
```

The `id` of 32 bytes receives the SKI, and `der` of 4096 bytes (more than our certificates need) the certificate. The
client then takes exactly one certificate with keyUsage `digitalSignature` (`Cert_sig`) and one with
`keyAgreement` (`Cert_enc`) ([4.1](#41-keys)), each with a `CKA_ID` that matches a private key (`FindKey`,
[5.2.5](#525-search-for-the-key-findkeykeyclass-id)); otherwise the token is rejected.

## 5.3 Enrolment

The CA verifies the person and authorizes exactly one enrolment. The user's app generates the keys on the user's token
and requests the certificates from the CA. The server relays the exchange, so neither side has to be online at the same
time as the other. The CA never generates, sees or holds the user's private keys (R6).

The exchange is Certificate Management over CMS (CMC, RFC 5272 as updated by RFC 6402) with the algorithms of
[2.1](#21-ua-standards-register). We additionally define the `Invite` [5.3.2](#532-invite) structure (that names the
enrolment and the person), and the server operations that store and return the exchanged structures (server API).

During the enrolment, the user and the CA exchange messages wrapped into `PKIData` (signed by the user) and
`PKIResponse` (signed by the CA).

```mermaid
sequenceDiagram
    participant TU as User token
    actor U as User
    participant S as Server
    actor CA as CA
    participant TCA as CA token
    U ->> CA: Presents the token and an ID document
    CA ->> CA: Verifies identity
    CA ->> TU: (Optionally) InitToken(SO PIN, user PIN), no keys
    CA ->> TCA: Sign(H(InviteBody))
    CA ->> S: Invite
    CA -->> U: One-time code
    Note over CA: The CA may go offline
    U ->> S: Fetch the enrolment by enrolmentId (from the code)
    S -->> U: Invite
    U ->> TU: GenerateKeyPair(sig), GenerateKeyPair(enc)
    U ->> TU: Sign the PKCS#10 request, Sign the SignedData
    U ->> S: PKIData with the certification requests
    Note over U: The user may go offline
    CA ->> S: Fetch the enrolments of its codes
    S -->> CA: Invite, PKIData
    CA ->> CA: Check the code proof, signatures, points, operator decides
    CA ->> TCA: Encrypt the challenge y to PK_enc, Sign the SignedData
    CA ->> S: PKIResponse with the challenge
    U ->> S: Fetch the enrolment
    S -->> U: PKIResponse with the challenge
    U ->> TU: DeriveKEK(SK_enc, E, ukm, unwrap), UnwrapCEK
    U ->> TU: Sign the SignedData
    U ->> S: PKIData with the decrypted challenge
    CA ->> S: Fetch the enrolments of its codes
    S -->> CA: PKIData with the decrypted challenge
    CA ->> CA: Check the decrypted challenge, issue Cert_sig and Cert_enc
    CA ->> TCA: Sign the certificates, Sign the SignedData
    CA ->> S: Cert_sig, Cert_enc
    CA ->> S: PKIResponse with the certificates
    U ->> S: Fetch the enrolment
    S -->> U: PKIResponse with the certificates
    U ->> TU: StoreCertificate(Cert_sig), StoreCertificate(Cert_enc)
```

### 5.3.1 Token initialization

If needed, the CA may initialize or wipe and re-initialize user's token ([5.2.2](#522-initialize-new-token-inittoken)).
It sets its own SO PIN and the user PIN, which the person types on the CA workstation.

### 5.3.2 Invite

The `Invite` is the CA's permission for one enrolment. It specifies the enrolment identifier, the display name and
validity of the future certificates, and the deadline. The CA builds and submits it to the server after verifying the
person.

First the CA generates the one-time `code = Random(16)` (128 bits) with the CA token's `Random`
([5.2.10](#5210-get-random-bytes-randomn)) combined with its host DRBG as in [5.7](#57-sending-protocol). The code is
the shared secret of CMC (RFC 5272 §6.2.1): it proves later that the certification requests come from the invited
person ([5.3.4](#534-pkidata-with-the-certification-requests)). It is shown to the person in its text form, base32,
lowercase, no padding, 26 characters; everywhere below, "the code" is this text form. The enrolment is named by an
identifier derived from it:

```
enrolmentId = first 16 bytes of Kupyna-256( "MAIL-ENROL-ID-v1" ‖ code )
```

Only the CA and the person know the code, so only they can name the enrolment to the server, and both keep
`enrolmentId` to themselves. The server relays whatever arrives under it in turn, so whoever learns it could block the
enrolment by sending a message first; completing the enrolment would still need the code, `SK_sig` and `SK_enc`
(5.3.4 to 5.3.7).

```asn1
Invite ::= SEQUENCE {
  body          InviteBody,
  signature     OCTET STRING (SIZE (64)) }

InviteBody ::= SEQUENCE {
  context       UTF8String,
  enrolmentId   OCTET STRING (SIZE (16)),
  displayName   UTF8String,
  validityDays  INTEGER (1..4294967295),
  expiresAt     GeneralizedTime }
```

| Field          | Value                                                                                                                       |
|----------------|-----------------------------------------------------------------------------------------------------------------------------|
| `context`      | `"MAIL-INVITE-v1"`                                                                                                          |
| `enrolmentId`  | first 16 bytes of `Kupyna-256( "MAIL-ENROL-ID-v1" ‖ code )`                                                                 |
| `displayName`  | it becomes the `CN` of both certificates ([4.2](#42-certificate-profile))                                                   |
| `validityDays` | how long both certificates are valid, in days from issuance ([5.3.7](#537-pkiresponse-with-the-certificates))               |
| `expiresAt`    | at most `T_invite` after signing ([5.12.1](#5121-sizes-and-times))                                                          |
| `signature`    | the CA token's `Sign` ([5.2.8](#528-sign-message-signhash)) of `Kupyna-256(DER(body))`, 64 B ([5.12.6](#5126-byte-layouts)) |

The CA registers the `Invite` with the server. The whole enrolment ends by `expiresAt`: the server accepts each of its
four messages only until then, and neither side continues it afterwards. The CA is responsible for sharing the code
with the person securely. Since the app already knows `CA_root` and the server ([4.5](#45-ca),
[5.5](#55-authentication)), the code is all the person needs to find the `Invite`. The CA keeps only the code, secret,
until the enrolment ends: issued, rejected, or expired ([5.3.7](#537-pkiresponse-with-the-certificates)).

The user's app, given the code, derives `enrolmentId`, fetches the enrolment from the server and verifies the `Invite`:
the signature with `CA_root`, that it names this `enrolmentId`, and that `expiresAt` has not passed. It shows the
`displayName` to the person, who confirms it is theirs.

### 5.3.3 CMC messages

The four CMC messages share one CMS form. Each is a `ContentInfo` ([5.6.1](#561-outerenvelope)) with
`contentType = id-signedData` holding a `SignedData` built as for a message ([5.6.3](#563-signeddata)). The signed
content is either a `PKIData` (RFC 5272 §3.2.1) from the user or a `PKIResponse` (§4.2.1) from the CA.

| Field                                                            | Message from user                        | Message from CA                                                                             |
|------------------------------------------------------------------|------------------------------------------|---------------------------------------------------------------------------------------------|
| `EncapsulatedContentInfo.eContentType` and `id-contentType` attr | `id-cct-PKIData`                         | `id-cct-PKIResponse`                                                                        |
| `EncapsulatedContentInfo.eContent`                               | `DER(PKIData)`                           | `DER(PKIResponse)`                                                                          |
| `certificates`                                                   | absent                                   | absent, except `Cert_sig` and `Cert_enc` in [5.3.7](#537-pkiresponse-with-the-certificates) |
| `SignerInfo.sid`                                                 | `subjectKeyIdentifier` = SKI of `PK_sig` | `subjectKeyIdentifier` = SKI of `CA_root`                                                   |
| `SignerInfo.signature`                                           | by user (`SK_sig`)                       | by CA (`CA_root`)                                                                           |

The user's `SignedData` signature is also the proof of possession of `SK_sig` for everything inside, and it binds
`PK_enc` to `PK_sig`, since both certification requests are inside one signed `PKIData`.

```asn1
PKIData ::= SEQUENCE {
  controlSequence    SEQUENCE SIZE (0..MAX) OF TaggedAttribute,
  reqSequence        SEQUENCE SIZE (0..MAX) OF TaggedRequest,
  cmsSequence        SEQUENCE SIZE (0..MAX) OF TaggedContentInfo,
  otherMsgSequence   SEQUENCE SIZE (0..MAX) OF OtherMsg }

PKIResponse ::= SEQUENCE {
  controlSequence    SEQUENCE SIZE (0..MAX) OF TaggedAttribute,
  cmsSequence        SEQUENCE SIZE (0..MAX) OF TaggedContentInfo,
  otherMsgSequence   SEQUENCE SIZE (0..MAX) OF OtherMsg }
```

| Field              | Value                                                                                                            |
|--------------------|------------------------------------------------------------------------------------------------------------------|
| `controlSequence`  | the controls: small typed values that provide additional metadata about messages                                 |
| `reqSequence`      | exists only in `PKIData`: the two certification requests ([5.3.4](#534-pkidata-with-the-certification-requests)) |
| `cmsSequence`      | empty                                                                                                            |
| `otherMsgSequence` | empty                                                                                                            |

Every control is a `TaggedAttribute` (§3.2.1.1), and every control and request carries a `BodyPartID` (§3.2.2), the
number by which the other side refers to it:

```asn1
TaggedAttribute ::= SEQUENCE {
  bodyPartID         BodyPartID,
  attrType           OBJECT IDENTIFIER,
  attrValues         SET OF AttributeValue }

BodyPartID ::= INTEGER (0..4294967295)
```

| Field        | Value                                                  |
|--------------|--------------------------------------------------------|
| `bodyPartID` | fixed per message, as in the table below               |
| `attrType`   | the control's OID ([5.12.2](#5122-object-identifiers)) |
| `attrValues` | exactly one value, of the control's type               |

The body part IDs are fixed, so each side knows where to find every part.

| `bodyPartID` | `PKIData` with the certification requests ([5.3.4](#534-pkidata-with-the-certification-requests)) | `PKIResponse` with the challenge ([5.3.5](#535-pkiresponse-with-the-challenge)) | `PKIData` with the decrypted challenge ([5.3.6](#536-pkidata-with-the-decrypted-challenge)) | `PKIResponse` with the certificates ([5.3.7](#537-pkiresponse-with-the-certificates)) |
|--------------|---------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------|
| `1`          | `transactionId`                                                                                   | `transactionId`                                                                 | `transactionId`                                                                             | `transactionId`                                                                       |
| `2`          | `senderNonce`                                                                                     | `senderNonce`                                                                   | `senderNonce`                                                                               | `senderNonce`                                                                         |
| `3`          | `identification`                                                                                  | `recipientNonce`                                                                | `recipientNonce`                                                                            | `recipientNonce`                                                                      |
| `4`          | `identityProofV2`                                                                                 | `statusInfoV2`                                                                  | `decryptedPOP`                                                                              | `statusInfoV2`                                                                        |
| `5`          | —                                                                                                 | `encryptedPOP`, only when challenged                                            | —                                                                                           | —                                                                                     |
| `10`         | `tcr`: PKCS #10 for `PK_sig`                                                                      | —                                                                               | `tcr`, the same                                                                             | —                                                                                     |
| `11`         | `crm`: CRMF for `PK_enc`                                                                          | —                                                                               | `crm`, the same                                                                             | —                                                                                     |

Three controls are in all four messages and tie them into one exchange (§6.6):

```asn1
TransactionId  ::= INTEGER        -- id-cmc-transactionId
SenderNonce    ::= OCTET STRING   -- id-cmc-senderNonce
RecipientNonce ::= OCTET STRING   -- id-cmc-recipientNonce
```

| Control          | Value                                                                                                                  |
|------------------|------------------------------------------------------------------------------------------------------------------------|
| `transactionId`  | 16 random bytes as a positive `INTEGER`, chosen by the user's app in the first `PKIData` and repeated in every message |
| `senderNonce`    | 16 fresh random bytes in every message                                                                                 |
| `recipientNonce` | the `senderNonce` of the message being answered; absent in the first `PKIData`                                         |

The user's app keeps the `senderNonce` it sent ([5.3.4](#534-pkidata-with-the-certification-requests)). The CA reads
its own back from its `PKIResponse` stored on the server ([5.3.7](#537-pkiresponse-with-the-certificates)). Each side
accepts the next message only if its `recipientNonce` equals that value, so a message cannot be replayed into another
step or another enrolment.

```mermaid
flowchart TB
    CI["ContentInfo: id-signedData"]
    SD["SignedData: signed by SK_sig (user) or the CA key"]
    PD["PKIData (user): controlSequence, reqSequence"]
    PR["PKIResponse (CA): controlSequence"]
    CI --> SD
    SD --> PD
    SD --> PR
```

### 5.3.4 `PKIData` with the certification requests

The user's first message asks for the two certificates and proves that the sender knows the code.

The user's app opens the token and logs in with the user PIN ([5.2.1](#521-session)). The token MUST hold no key
labelled `LABEL_SIG` or `LABEL_ENC` — otherwise it was not initialized for this enrolment and the app stops. The app
generates `SK_sig` and `SK_enc` ([5.2.3](#523-generate-new-key-pair-generatekeypairusage)), reads `PK_sig` and `PK_enc`
([5.2.6](#526-get-public-key-by-object-publicpointhpublickey)), and computes both SKIs
([4.3](#43-subject-key-identifier-ski)) and the `UserID` ([4.4](#44-userid)). Then it builds the `PKIData`:

| Field                             | Value                                                                                                                                                       |
|-----------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `controlSequence`                 | four controls, body parts `1` to `4`, in this order:                                                                                                        |
| ↳ `transactionId`                 | random ID of this enrolment exchange, repeated in all four messages ([5.3.3](#533-cmc-messages))                                                            |
| ↳ `senderNonce`                   | fresh random value that the CA's answer must echo ([5.3.3](#533-cmc-messages))                                                                              |
| ↳ `identification`                | `enrolmentId` in text form ([Proof of the code](#proof-of-the-code))                                                                                        |
| ↳ `identityProofV2`               | MAC over `reqSequence` under a key made from the code ([Proof of the code](#proof-of-the-code))                                                             |
| `reqSequence`                     | two certification requests: `tcr` for `PK_sig` (body part `10`) and `crm` for `PK_enc` (body part `11`) ([Certification requests](#certification-requests)) |
| `cmsSequence`, `otherMsgSequence` | empty                                                                                                                                                       |

#### Certification requests

Each request is one `TaggedRequest` (RFC 5272 §3.2.1.2). The signing key uses the PKCS #10 form
(`TaggedCertificationRequest`), which the key signs itself. The encryption key cannot sign, so it uses the CRMF form
(`CertReqMsg`), which allows a request without a signature:

```asn1
TaggedRequest ::= CHOICE {
  tcr   [0] TaggedCertificationRequest,
  crm   [1] CertReqMsg }
```

The definition of `TaggedCertificationRequest` following PKCS #10 for `PK_sig` (RFC 2986):

```asn1
TaggedCertificationRequest ::= SEQUENCE {
  bodyPartID            BodyPartID,
  certificationRequest  CertificationRequest }

CertificationRequest ::= SEQUENCE {
  certificationRequestInfo  CertificationRequestInfo,
  signatureAlgorithm        AlgorithmIdentifier,
  signature                 BIT STRING }

CertificationRequestInfo ::= SEQUENCE {
  version        INTEGER (0),
  subject        Name,
  subjectPKInfo  SubjectPublicKeyInfo,
  attributes     [0] Attributes }
```

| Field                | Value                                                                                                                                                            |
|----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `bodyPartID`         | `10`                                                                                                                                                             |
| `version`            | `0`                                                                                                                                                              |
| `subject`            | `UID=<UserID>, CN=<Invite displayName>` ([4.2](#42-certificate-profile))                                                                                         |
| `subjectPKInfo`      | SPKI of `PK_sig`, as in the certificate ([4.2](#42-certificate-profile))                                                                                         |
| `attributes`         | `extensionRequest` with the `subjectKeyIdentifier` extension = SKI of `PK_sig`                                                                                   |
| `signatureAlgorithm` | `Dstu4145WithDstu7564(256)pb`, no parameters                                                                                                                     |
| `signature`          | `SK_sig` on the token over `Kupyna-256(DER(certificationRequestInfo))` ([5.2.8](#528-sign-message-signhash)), in the X.509 layout ([5.12.6](#5126-byte-layouts)) |

The definition of `CertReqMsg` following CRMF for `PK_enc` (RFC 4211):

```asn1
CertReqMsg ::= SEQUENCE {
  certReq    CertRequest,
  popo       ProofOfPossession OPTIONAL,
  regInfo    SEQUENCE SIZE (1..MAX) OF AttributeTypeAndValue OPTIONAL }

CertRequest ::= SEQUENCE {
  certReqId     INTEGER,
  certTemplate  CertTemplate,
  controls      Controls OPTIONAL }

CertTemplate ::= SEQUENCE {   -- only the fields used here
  subject       [5] Name,
  publicKey     [6] SubjectPublicKeyInfo,
  extensions    [9] Extensions }
```

| Field                     | Value                                                                                                                            |
|---------------------------|----------------------------------------------------------------------------------------------------------------------------------|
| `certReqId`               | `11`, which CMC uses as the body part ID                                                                                         |
| `certTemplate.subject`    | `UID=<UserID>, CN=<Invite displayName>`, the same as in `tcr`                                                                    |
| `certTemplate.publicKey`  | SPKI of `PK_enc`                                                                                                                 |
| `certTemplate.extensions` | `subjectKeyIdentifier` = SKI of `PK_enc`, by which the CA addresses the challenge ([5.3.5](#535-pkiresponse-with-the-challenge)) |
| `controls`, `regInfo`     | absent                                                                                                                           |
| `popo`                    | absent                                                                                                                           |

#### Proof of the code

Following RFC 5272 (§6.2.1, §6.2.3) we use the following controls to prove that the request comes from the holder of the
code:

- `identification` — is a CMC control holding a text string that names the shared secret to the receiver (§6.2.3). We
  put the `enrolmentId` in text form: base32, lowercase, no padding, 26 characters
  ([5.12.3](#5123-strings-and-labels)).
- `identityProofV2` is the proof itself: a MAC over the certification requests under a key made from the code and
  `identification` (§6.2.1).

```asn1
Identification ::= UTF8String        -- id-cmc-identification

IdentifyProofV2 ::= SEQUENCE {        -- id-cmc-identityProofV2; "Identify" is RFC 5272's spelling
  proofAlgID  AlgorithmIdentifier,
  macAlgID    AlgorithmIdentifier,
  witness     OCTET STRING }
```

| Control / field  | Value                                                                                                                                  |
|------------------|----------------------------------------------------------------------------------------------------------------------------------------|
| `identification` | `enrolmentId` in text form, as above                                                                                                   |
| `proofAlgID`     | Kupyna-256                                                                                                                             |
| `macAlgID`       | Kupyna-256-KMAC                                                                                                                        |
| `witness`        | `Kupyna-256-KMAC(key, DER(reqSequence))`, 32 B, where `key = Kupyna-256(code ‖ identification)`, both as UTF-8 without type and length |

The `witness` covers `reqSequence` exactly as encoded in the `PKIData`. The app MUST wipe the code and `key` right
after.

Finally, the app signs the `PKIData` in its `SignedData` with `SK_sig` ([5.3.3](#533-cmc-messages)) and submits it to
the server. The server stores it if the `Invite` is registered, has not expired and has no request yet. The app keeps
the `enrolmentId`, the `transactionId`, its `senderNonce` and this `ContentInfo` until the enrolment ends, so the user
may close it and return later. A second, different `PKIData` of this kind for the same `Invite` is refused.

### 5.3.5 `PKIResponse` with the challenge

Next, on receiving the certification requests, the CA either rejects the enrolment or challenges the user to prove
possession of `SK_enc`.

The CA, whenever it is online, derives the `enrolmentId` of every code it holds and fetches those enrolments from the
server. Enrolments are fetched by ID only, and the IDs stay with the CA and the person (5.3.2). If there is any with the
certification requests and no `PKIResponse`, and its `expiresAt` has not passed, the CA verifies it as follows:

1. The `Invite` signature verifies with `CA_root`, and the `Invite` names the `enrolmentId` the CA asked for.
2. The `identification` is the text form of that `enrolmentId`, and `witness` verifies with the code
   ([5.3.4](#534-pkidata-with-the-certification-requests)).
3. The `PK_sig` from `tcr` and `PK_enc` from `crm` are valid points ([5.11](#511-public-point-validation)).
4. The PKCS #10 signature and the `SignedData` signature verify with `PK_sig`, and `sid` is the SKI of `PK_sig`.
5. Both subjects are `UID=<UserID>, CN=<Invite displayName>`, where `UserID = Kupyna-256(DER(SPKI of PK_sig))`
   ([4.4](#44-userid)).
6. The `PKIData` has the form of [5.3.4](#534-pkidata-with-the-certification-requests): the four controls with body
   parts `1` to `4` and no `recipientNonce`, `tcr` with body part `10` and `crm` with `certReqId` `11`, no `popo`, and
   in each request the `subjectKeyIdentifier` equals the SKI of its key ([4.3](#43-subject-key-identifier-ski)).

The CA decides on rejection or approval by sending the `PKIResponse` that carries `transactionId`, `senderNonce`,
`recipientNonce` ([5.3.3](#533-cmc-messages)) and the status:

```asn1
CMCStatusInfoV2 ::= SEQUENCE {          -- id-cmc-statusInfoV2, RFC 5272 §6.1.1
  cMCStatus     CMCStatus,
  bodyList      SEQUENCE SIZE (1..MAX) OF BodyPartReference,
  statusString  UTF8String OPTIONAL,
  otherInfo     OtherStatusInfo OPTIONAL }
```

| Field          | Rejected                                                                                     | Challenged                                          |
|----------------|----------------------------------------------------------------------------------------------|-----------------------------------------------------|
| `cMCStatus`    | `failed`                                                                                     | `failed`: the requests cannot be granted yet (§6.7) |
| `bodyList`     | `10`, `11`                                                                                   | `10`, `11`                                          |
| `otherInfo`    | `failInfo`: `badIdentity` for check 2, `badMessageCheck` for check 4, `badRequest` otherwise | `failInfo`: `popRequired`                           |
| `statusString` | absent                                                                                       | absent                                              |

A rejection ends the enrolment ([5.3.7](#537-pkiresponse-with-the-certificates)). An approval challenges the user to
prove possession of `SK_enc`:

```asn1
EncryptedPOP ::= SEQUENCE {             -- id-cmc-encryptedPOP, RFC 5272 §6.7
  request       TaggedRequest,
  cms           ContentInfo,
  thePOPAlgID   AlgorithmIdentifier,
  witnessAlgID  AlgorithmIdentifier,
  witness       OCTET STRING }
```

| Field          | Value                                                                                   |
|----------------|-----------------------------------------------------------------------------------------|
| `request`      | the unchanged `crm` request                                                             |
| `cms`          | `ContentInfo` with `id-envelopedData`: challenge `y = Random(32)` encrypted to `PK_enc` |
| `thePOPAlgID`  | Kupyna-256-KMAC ([5.3.6](#536-pkidata-with-the-decrypted-challenge))                    |
| `witnessAlgID` | Kupyna-256                                                                              |
| `witness`      | `Kupyna-256(y)`                                                                         |

The `cms` is an `EnvelopedData` ([5.6.2](#562-envelopeddata)) with one recipient, built exactly as for a message, except
that:

- the `encryptedContentInfo.contentType` is `id-data`,
- the content is `y` instead of a `SignedData`,
- the `rid` is the SKI of `PK_enc` from the `crm` request, since no certificate exists yet.

To encrypt `y` the CA follows the sending protocol ([5.7](#57-sending-protocol)). It generates an ephemeral key pair,
derives the KEK, generates a random CEK, encrypts `y` with it and wraps the CEK with the KEK. Afterwards the ephemeral
key pair, the CEK and the KEK are destroyed on the token. The CA keeps `y` with the code, signs the
`PKIResponse` and posts it to the server.

### 5.3.6 `PKIData` with the decrypted challenge

On receiving the challenge, the user's app decrypts it and answers with a second `PKIData`, which only the holder of
`SK_enc` can do.

The user's app fetches the enrolment and checks the `PKIResponse`: its signature with `CA_root`, `transactionId`, and
that `recipientNonce` equals its own `senderNonce`. A `failInfo` other than `popRequired` is a rejection
([5.3.7](#537-pkiresponse-with-the-certificates)). Otherwise, the app checks that `EncryptedPOP.request` is exactly the
`crm` of its first `PKIData`, and decrypts `cms` as a recipient does ([5.8](#58-receiving-protocol)): check 1 of
[5.8.1](#581-verification-order) for the `EnvelopedData` alone, then checks 2 and 3. The app MUST check that
`Kupyna-256(y)` equals `witness`, otherwise it stops the enrolment.

Below, `DER(crm)` is the DER of the `crm` `TaggedRequest` (body part `11`) exactly as encoded in the first `PKIData`,
which is also `EncryptedPOP.request`.

The new `PKIData` carries the answer:

```asn1
DecryptedPOP ::= SEQUENCE {             -- id-cmc-decryptedPOP, RFC 5272 §6.7
  bodyPartID    BodyPartID,
  thePOPAlgID   AlgorithmIdentifier,
  thePOP        OCTET STRING }
```

| Field / control   | Value                                                                                             |
|-------------------|---------------------------------------------------------------------------------------------------|
| `bodyPartID`      | `11`                                                                                              |
| `thePOPAlgID`     | Kupyna-256-KMAC ([5.12.4](#5124-fixed-field-values))                                              |
| `thePOP`          | `Kupyna-256-KMAC(y, DER(crm))`, 32 B                                                              |
| `controlSequence` | `transactionId`, a fresh `senderNonce`, `recipientNonce` = the CA's `senderNonce`, `decryptedPOP` |
| `reqSequence`     | the same two requests: `tcr` from the first `PKIData`, `crm` from `EncryptedPOP.request`          |

The app signs the `PKIData` with `SK_sig` ([5.3.3](#533-cmc-messages)) and submits it before `expiresAt`
([5.3.2](#532-invite)). It keeps the new `senderNonce` in place of the first. After decryption of `y` the CEK and the
KEK are wiped and destroyed.

```mermaid
sequenceDiagram
    participant TU as User token
    actor User
    actor CA
    participant TCA as CA token
    CA ->> TCA: GenerateEphemeral, DeriveKEK(e, PK_enc, ukm, wrap),<br/>ImportCEK(cek), WrapCEK
    TCA -->> CA: E, encryptedKey
    CA ->> CA: cms = EnvelopedData(SKI(PK_enc), Kalyna-CFB-encrypt(cek, iv, y))
    CA ->> User: PKIResponse: EncryptedPOP {crm, cms, witness = H(y)}
    CA ->> TCA: Destroy e, E, CEK, KEK
    User ->> TU: DeriveKEK(SK_enc, E, ukm, unwrap), UnwrapCEK(encryptedKey)
    TU -->> User: CEK
    User ->> User: y = Kalyna-CFB-decrypt(CEK, iv, encryptedContent), check H(y) = witness
    User ->> TU: Destroy KEK, CEK
    User -->> CA: PKIData: DecryptedPOP {thePOP = KMAC(y, DER(crm))}
    User ->> User: Wipe CEK, y
    CA ->> CA: The proof passes iff thePOP = KMAC(y, DER(crm))
```

### 5.3.7 `PKIResponse` with the certificates

On receiving the decrypted challenge, the CA issues the certificates, or rejects the enrolment if the proof failed.

The CA fetches enrolments, and if there is any with the decrypted challenge and no answer, and its `expiresAt` has not
passed, the CA verifies it as follows:

- The CA reads its own `PKIResponse` with the challenge back from the enrolment and verifies its signature, and that it
  answers the first `PKIData` (the same `transactionId`, `recipientNonce` equal to its `senderNonce`).
- It checks that the new `PKIData` carries the same `transactionId`, that its `recipientNonce` equals
  the `senderNonce` of that `PKIResponse`, that its `SignedData` verifies with the same `PK_sig`, that its `reqSequence`
  equals that of the first `PKIData`, and that `thePOP = Kupyna-256-KMAC(y, DER(crm))`
  ([5.3.6](#536-pkidata-with-the-decrypted-challenge)).

If all pass, the CA builds `Cert_sig` and `Cert_enc` ([4.2](#42-certificate-profile)) with `notBefore` = the time of
issuance less the clock skew tolerance ([5.12.1](#5121-sizes-and-times)), so that a server or user clock slightly
behind the CA's accepts them at once, and `notAfter` = `notBefore` + `validityDays` × 86 400 s of the `Invite`; it signs
each `tbsCertificate` with the CA key and answers:

| Field                       | Issued                                           | Rejected                                                                                           |
|-----------------------------|--------------------------------------------------|----------------------------------------------------------------------------------------------------|
| `CMCStatusInfoV2.cMCStatus` | `success`                                        | `failed`                                                                                           |
| `CMCStatusInfoV2.bodyList`  | `10`, `11`                                       | `10`, `11`                                                                                         |
| `CMCStatusInfoV2.otherInfo` | absent                                           | `failInfo`: `popFailed` for the proof, `badMessageCheck` for the signature, `badRequest` otherwise |
| other controls              | `transactionId`, `senderNonce`, `recipientNonce` | the same                                                                                           |
| `SignedData.certificates`   | `Cert_sig` and `Cert_enc` (RFC 5272 §4.2)        | absent                                                                                             |

On success the CA first lists the pair in the directory ([4.6](#46-certificate-management)) and keeps it in its own
records for revocation ([5.4](#54-revocation)), and only then posts the `PKIResponse`, so the user never holds
certificates the directory does not list. If the server refuses that `PKIResponse` because `expiresAt` has passed in
between, the CA revokes the pair ([5.4](#54-revocation)).

The CA deletes the code and `y` when the enrolment ends: after posting either a rejection or the certificates, or once
`expiresAt` has passed.

The user's app fetches the enrolment and checks this `PKIResponse` as it checked the first one. On `success` it MUST
check that both certificates follow the profile ([4.2](#42-certificate-profile)) and verify with `CA_root`, that their
public keys are `PK_sig` and `PK_enc`, that both subjects are `UID=<own UserID>, CN=<Invite displayName>`, and that both
have `notAfter` − `notBefore` = `validityDays` × 86 400 s of the `Invite`. Then it stores both on the token
([5.2.14](#5214-save-certificate-after-it-was-issued-storecertificateusage-cert)).

On a rejection in either `PKIResponse`, when its own checks fail, or when `expiresAt` passes before the certificates
arrive, the app destroys both key pairs ([5.2.7](#527-destroy-key-object-destroyhobject)) and forgets the enrolment.

## 5.4 Revocation

To revoke user certificates, the CA creates and signs a Certificate Revocation List (CRL, RFC 5280) during the following
flow:

```mermaid
sequenceDiagram
    participant TCA as CA Token
    actor CA as CA
    participant S as Server
    actor C as Clients
    CA ->> CA: Build TBSCertList for all revoked<br/>certificates and (crlNumber + 1)
    CA ->> TCA: Sign(H(TBSCertList)) for CertificateList (CRL)
    TCA -->> CA: CertificateList
    CA ->> S: CertificateList
    S ->> S: Verify signature, remove listed<br/>Cert_sig and Cert_enc from records
    S ->> S: Invalidate session tokens of the UserID,<br/>refuse new sessions and deliveries
    S -->> C: Observers updates<br/>(before sending, on receiving)
```

| Field                 | Value                                                                                                                            |
|-----------------------|----------------------------------------------------------------------------------------------------------------------------------|
| `version`             | v2                                                                                                                               |
| `signature`           | `Dstu4145WithDstu7564(256)pb`                                                                                                    |
| `issuer`              | CA subject                                                                                                                       |
| `thisUpdate`          | time of signing                                                                                                                  |
| `revokedCertificates` | serial numbers of `Cert_sig` and `Cert_enc` ([4.2](#42-certificate-profile)) of the revoked user, `revocationDate`, `reasonCode` |
| extensions            | `cRLNumber` (strictly increasing), `authorityKeyIdentifier`                                                                      |

We assume that the server accepts a CRL only if it verifies against the pinned CA certificate ([4.5](#45-ca)) and its
`cRLNumber` is greater than the last applied one. This blocks replays. The CA takes the serials from its records of
issued pairs ([5.3.7](#537-pkiresponse-with-the-certificates)). The server refuses to list any pair with a revoked
serial.

## 5.5 Authentication

As we cannot establish a TLS channel with DSTU cryptography, we have to rely on the server's TLS ECDSA P-384
certificate. The connection MUST be TLS 1.3 (RFC 9846); the client MUST NOT send the authentication below as 0-RTT early
data, since the exporter value is only defined for the completed handshake. The client establishes a TLS 1.3 connection
to the server, and then the server verifies the client's ownership of the certificate using the two-pass unilateral
authentication mechanism of DSTU ISO/IEC 9798-3:2021 ([2.1](#21-ua-standards-register)). Using DSTU terminology: the
server is the verifier, the client the claimant;`serverId`is the verifier's identifier;`issuedAt`, `userId`, and
`channelBinding`are the signed text fields.

```mermaid
sequenceDiagram
    participant T as Token
    participant C as User
    participant S as Server
    C ->> C: Pinned server TLS ECDSA P-384 certificate
    C ->> S: TLS 1.3 handshake, server cert must equal the pin
    C ->> S: UserID
    S -->> C: Challenge(serverId, nonce, issuedAt)
    C ->> C: cb = TLS-Exporter("EXPORTER-Channel-Binding", 32)
    C ->> T: Sign(H(DER(AuthTBS)))
    T -->> C: signature
    C ->> S: signature
    S ->> S: Verify
    S -->> C: sessionToken, serverTime
```

```asn1
AuthTBS ::= SEQUENCE {
  context         UTF8String,
  serverId        UTF8String,
  nonce           OCTET STRING (SIZE (32)),
  issuedAt        GeneralizedTime,
  userId          UserID,
  channelBinding  OCTET STRING (SIZE (32)) }
```

| Field            | Value                                                 |
|------------------|-------------------------------------------------------|
| `context`        | "MAIL-AUTH-v1"                                        |
| `serverId`       | Server's DNS name                                     |
| `nonce`          | Server's challenge                                    |
| `issuedAt`       | Time of challenge issuance                            |
| `userId`         | UserID                                                |
| `channelBinding` | TLS exporter value of this connection (RFC 9266).<br> |

The server verifies:

1. The nonce was issued by it, is unused, and `now − issuedAt ≤ 60 s` ([5.12.1](#5121-sizes-and-times)).
2. `Cert_sig` for `UserID` is not revoked, the user is not disabled for inactivity
   ([4.6](#46-certificate-management)), and `Cert_sig` passes path validation to the pinned CA ([4.5](#45-ca)),
   conforming to the profile ([4.2](#42-certificate-profile)).
3. The signature is valid over `AuthTBS`, rebuilt with the server's own `serverId`, `nonce`, and `cb`. The
   `signature` is the 64-byte signature of [5.12.6](#5126-byte-layouts).

TLS exporter is a function that creates a secret value derived from the TLS connection secret. This value is the same on
both sides, which allows us to bind AuthTBS to the concrete TLS channel.

Channel binding ties the signed response to the TLS connection on which the challenge was received, so a challenge
cannot be relayed to another connection.

On success the server issues a session token, a self-contained structure authenticated with a server-held key:

```asn1
SessionToken ::= SEQUENCE {
  body  SessionTokenBody,
  mac   OCTET STRING (SIZE (32)) }

SessionTokenBody ::= SEQUENCE {
  context    UTF8String,              -- "MAIL-SESSION-v1"
  userId     UserID,
  issuedAt   GeneralizedTime,
  expiresAt  GeneralizedTime,         -- issuedAt + T_session
  nonce      OCTET STRING (SIZE (16)) }
```

where `mac = Kupyna-256-KMAC(K_session, DER(body))`, the keyed mode of DSTU 7564:
2014 ([5.12.2](#5122-object-identifiers)). The `K_session` is a 32-byte key generated by the server from a DSTU ISO/IEC
18031 DRBG, held in memory only and never exported.

The server MAY rotate `K_session`, then a token under a retired key is simply invalid. The client treats the token as
opaque, adds it to every request ([5.7](#57-sending-protocol), [5.8](#58-receiving-protocol)) over any TLS connection to
the pinned server([5.12.4](#5124-fixed-field-values)), keeps it in memory only, and ends the session
([5.5.1](#551-session-end)) and discards the token at exit.

The server keeps a record of every session it issued, identified by the token's `nonce`, with the time it was last used,
until its `expiresAt`. On every request the server verifies: `mac` under `K_session` (constant-time comparison),
`context`, `expiresAt > now`, that the session has not ended ([5.5.1](#551-session-end)), and that `Cert_sig` for
`userId` is not revoked and the user is not disabled for inactivity ([4.6](#46-certificate-management)), which refuses
the tokens of a revoked user without a revocation list ([5.4](#54-revocation)). A request that fails any of these MUST
be refused, and the client re-authenticates ([5.5.3](#553-client-lock-and-re-authentication)).

The token is bearer material protected in transit by the pinned TLS connection. The
`T_session` ([5.12.1](#5121-sizes-and-times)) bounds the damage from a token leaked on a compromised device that never
ended its session.

### 5.5.1 Session end

A session ends at the first of:

- **Logout:** the client ends its session by notifying the server about it. The server refuses the token
  from then on.
- **Expiry:** at `expiresAt` the server ends the session itself.
- **Inactivity:** a session unused for longer than `T_idle` ([5.12.1](#5121-sizes-and-times)) ends. The server records
  this session as ended.
- **Revocation:** a CRL that removes the user ends all sessions of that user ([5.4](#54-revocation)).

### 5.5.2 Failed authentications

After `N_fail` failed authentications of one `UserID`, each within `T_fail` of the one before, with no success between
them, the server puts that `UserID` in cooldown for `T_cooldown` ([5.12.1](#5121-sizes-and-times)):

- During the cooldown, the server refuses to issue a challenge for the `UserID` and refuses its signed responses;
- The cooldown ends by itself after `T_cooldown`, and the count starts again. A successful authentication resets the
  count;
- Sessions opened before the cooldown are not ended, since the failures may come from someone else.

### 5.5.3 Client lock and re-authentication

If the user do nothing for `T_idle` ([5.12.1](#5121-sizes-and-times)) in client app, the client locks the application,
assuming it:

- hides message content,
- ends the session ([5.5.1](#551-session-end)),
- discards the session token

The client asks for the PIN before the user can continue. The client also offers an explicit Lock action that does the
same at any time.

The client authenticates again with a new challenge ([5.5](#55-authentication)), only after the user enters the PIN,
and when:

- The client locked after `T_idle` without user input, or by the Lock action;
- The hardware token was removed. The client also discards the session token and hides message content;
- The server answered `401 sessionInvalid`;
- The session token expired (`expiresAt`).

## 5.6 Message structure

Each message is represented as an OuterEnvelope (the message itself) and a list of blobs. The list of blobs MAY be empty
if the message does not contain any attachments.

```
Server
├─ OuterEnvelope
│   ├─ header.blobIds = [blobId_0, blobId_1, ...] 
│   └─ content = EnvelopedData
│
├─ blob_0 = Blob ciphertext bytes (Kalyna-256/256-CFB)
└─ blob_1 = Blob ciphertext bytes (Kalyna-256/256-CFB)
```

The subsections below walk this structure from the outside in: [5.6.1](#561-outerenvelope) `OuterEnvelope`,
[5.6.2](#562-envelopeddata) `EnvelopedData`, [5.6.3](#563-signeddata) `SignedData`, [5.6.4](#564-payload) `Payload`;
[5.6.5](#565-attachments) describes the blobs.

First, we define our custom identifiers, used by several structures below:

```asn1
UserID ::= OCTET STRING (SIZE (32))
MessageID ::= OCTET STRING (SIZE (16))
BlobID ::= OCTET STRING (SIZE (16))
```

### 5.6.1 OuterEnvelope

On the server each message is represented via an **OuterEnvelope**:

```asn1
OuterEnvelope ::= SEQUENCE {
  header       OuterHeader,
  content      ContentInfo }
```

where header is

```asn1
OuterHeader ::= SEQUENCE {
  version      INTEGER (1),
  suiteId      INTEGER (1),
  messageId    MessageID,
  recipients   SEQUENCE SIZE (1..MAX) OF UserID,
  blobIds      SEQUENCE OF BlobID }
```

| Field        | Value                                                                                                                  |
|--------------|------------------------------------------------------------------------------------------------------------------------|
| `version`    | `1`                                                                                                                    |
| `suiteId`    | `1`                                                                                                                    |
| `messageId`  | `random(16)`                                                                                                           |
| `recipients` | every user that has a `RecipientEncryptedKey` in `EnvelopedData` ([5.6.2](#562-envelopeddata)), sender included        |
| `blobIds`    | `AttachmentRef.blobId` of each attachment, in `index` order ([5.6.4](#564-payload)); empty if there are no attachments |

where content is

```asn1
ContentInfo ::= SEQUENCE {
  contentType ContentType,
  content [0] EXPLICIT ANY DEFINED BY contentType }

ContentType ::= OBJECT IDENTIFIER
```

actually a wrapper for `EnvelopedData`:

| Field                 | Value                                         |
|-----------------------|-----------------------------------------------|
| `content.contentType` | `id-envelopedData`                            |
| `content.content`     | `EnvelopedData` ([5.6.2](#562-envelopeddata)) |

```mermaid
flowchart TB
    OE["OuterEnvelope"]
    HD["Header:<br/>(version, suiteId, messageId, recipients, blobIds)"]
    CN["Content:<br/>EnvelopedData"]
    OE --> HD
    OE --> CN
```

### 5.6.2 EnvelopedData

According to the UA RFC 5652 profile, EnvelopedData is a container for the encrypted payload (see
[`EncryptedContentInfo`](#encryptedcontentinfo)) for one or multiple recipients. The sender generates one CEK for the
message and wraps it for each participant (see [`RecipientInfo`](#recipientinfos)).

```asn1
EnvelopedData ::= SEQUENCE {
  version               CMSVersion,
  originatorInfo        [0] IMPLICIT OriginatorInfo OPTIONAL, -- unused
  recipientInfos        RecipientInfos,
  encryptedContentInfo  EncryptedContentInfo,
  unprotectedAttrs      [1] IMPLICIT UnprotectedAttributes OPTIONAL } -- unused
```

| Field                                | Value                         |
|--------------------------------------|-------------------------------|
| `version`                            | **2** (following UA RFC 5652) |
| `originatorInfo`, `unprotectedAttrs` | absent                        |

```mermaid
flowchart TB
    ED["EnvelopedData: (version, recipientInfos, encryptedContentInfo)"]
    RI["List of RecipientInfo: KeyAgreeRecipientInfo"]
    KARI["KeyAgreeRecipientInfo: (version, originator, ukm, keyEncryptionAlgorithm, recipientEncryptedKeys)"]
    OK["OriginatorIdentifierOrKey: OriginatorPublicKey: (algorithm, publicKey)"]
    REK["RecipientEncryptedKey: rid, encryptedKey"]
    KEA["KeyEncryptionAlgorithmIdentifier: (algorithm, parameters)"]
    ECI["EncryptedContentInfo: (contentType, contentEncryptionAlgorithm, encryptedContent)"]
    ED --> RI
    ED --> ECI
    RI --> KARI
    KARI --> OK
    KARI --> REK
    KARI --> KEA
```

#### RecipientInfos

In the present protocol we leverage only `KeyAgreeRecipientInfo` (defines that we generate KEK via DH and encrypt CEK
with it).

```asn1
RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo

RecipientInfo ::= CHOICE {
  ktri   KeyTransRecipientInfo,     -- unused
  kari   [1] KeyAgreeRecipientInfo,
  kekri  [2] KEKRecipientInfo,      -- unused
  pwri   [3] PasswordRecipientInfo, -- unused
  ori    [4] OtherRecipientInfo }   -- unused
  
```

##### KeyAgreeRecipientInfo

```asn1
KeyAgreeRecipientInfo ::= SEQUENCE {
  version                 CMSVersion,
  originator              [0] EXPLICIT OriginatorIdentifierOrKey,
  ukm                     [1] EXPLICIT UserKeyingMaterial OPTIONAL,
  keyEncryptionAlgorithm  KeyEncryptionAlgorithmIdentifier,
  recipientEncryptedKeys  RecipientEncryptedKeys }

```

| Field          | Value                                                                                                                                                                        |
|----------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `kari.version` | 3 (following UA RFC 5652)                                                                                                                                                    |
| `kari.ukm`     | 64 random bytes, carried into `SharedInfo.entityUInfo` ([5.9](#59-key-derivation)) so that the KDF input differs for every message even if an ephemeral key were ever reused |

##### OriginatorIdentifierOrKey

```asn1
OriginatorIdentifierOrKey ::= CHOICE {
  issuerAndSerialNumber  IssuerAndSerialNumber,    -- unused
  subjectKeyIdentifier   [0] SubjectKeyIdentifier, -- unused
  originatorKey          [1] OriginatorPublicKey } -- sender's ephemeral key

OriginatorPublicKey ::= SEQUENCE {
  algorithm  AlgorithmIdentifier,
  publicKey  BIT STRING }
```

| Field                           | Value                                                                                                                                                                                                         |
|---------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `kari.originator.originatorKey` | `algorithm = { Dstu4145WithDstu7564(256)pb, NULL }`; <br>`publicKey` = BIT STRING encapsulating an OCTET STRING with the compressed point `E` (33 bytes, little-endian, as in [4.2](#42-certificate-profile)) |

##### KeyEncryptionAlgorithmIdentifier

```asn1
KeyEncryptionAlgorithmIdentifier ::= AlgorithmIdentifier

AlgorithmIdentifier ::= SEQUENCE {
  algorithm    OBJECT IDENTIFIER,
  parameters   ANY DEFINED BY algorithm OPTIONAL }

-- for key agreement schemes the parameters are the key wrap algorithm:
KeyWrapAlgorithm ::= AlgorithmIdentifier

```

| Field                         | Value                                                                                                                                           |
|-------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| `kari.keyEncryptionAlgorithm` | `{ id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme (1.2.804.2.1.1.1.1.3.7), parameters = { id-dstu7624-wrap (1.2.804.2.1.1.1.1.1.3.11), NULL } }` |

##### RecipientEncryptedKeys

```asn1
RecipientEncryptedKeys ::= SEQUENCE OF RecipientEncryptedKey

RecipientEncryptedKey ::= SEQUENCE {
  rid           KeyAgreeRecipientIdentifier,
  encryptedKey  EncryptedKey }                  -- wrapped CEK

KeyAgreeRecipientIdentifier ::= CHOICE {
  issuerAndSerialNumber  IssuerAndSerialNumber, -- unused
  rKeyId                 [0] IMPLICIT RecipientKeyIdentifier }
```

| Field                         | Value                                                                                                                                                                                                                 |
|-------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `kari.recipientEncryptedKeys` | one entry per recipient (sender included), in the order of `recipients`: `rid = rKeyId(SKI(Cert_enc))`, `encryptedKey` = 96-byte `Dstu7624Wrap` output ([5.2.12](#5212-wrap-content-encryption-key-wrapcekhkek-hcek)) |

#### EncryptedContentInfo

Container for the encrypted message and encryption algorithm.

```asn1
EncryptedContentInfo ::= SEQUENCE {
  contentType                 ContentType,
  contentEncryptionAlgorithm  ContentEncryptionAlgorithmIdentifier,
  encryptedContent            [0] IMPLICIT EncryptedContent OPTIONAL }
```

| Field                                             | Value                                                                                              |
|---------------------------------------------------|----------------------------------------------------------------------------------------------------|
| `encryptedContentInfo.contentType`                | `id-signedData`: the decrypted content is a `SignedData` ([5.6.3](#563-signeddata))                |
| `encryptedContentInfo.contentEncryptionAlgorithm` | `{ id-Dstu7624cfb(256) (1.2.804.2.1.1.1.1.1.3.3.2), Dstu7624Parameters { iv = 32 random bytes } }` |
| `encryptedContentInfo.encryptedContent`           | `Kalyna-256/256-CFB(CEK, IV, DER(SignedData))`                                                     |

`Kalyna-256/256-CFB` is the mode DSTU 7624:2014 (section 8) denotes `Калина-256/256-CFB-256`, as mandated by Order
No. 687 (section 4, item 6): CFB with feedback width `q = 256` bits, equal to the block size
([5.12.1](#5121-sizes-and-times)). `C_0 = IV`, `C_i = P_i ⊕ Kalyna-256/256(CEK, C_{i-1})`; the final partial block is
XORed with the leftmost bytes of the last keystream block. No padding — the ciphertext has the length of the plaintext.
Decryption is the inverse with the same keystream. Note that `q` is not encoded in `Dstu7624Parameters`
([5.12.4](#5124-fixed-field-values)).

### 5.6.3 SignedData

```mermaid
flowchart TB
    SD["SignedData: (version, digestAlgorithms, encapContentInfo, certificates, signerInfos)"]
    ECI["EncapsulatedContentInfo: (eContentType, eContent)"]
    SI["SignerInfo: version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature"]
    SA["SignedAttributes: array of id-contentType, id-signingTime, id-messageDigest"]
    SD --> ECI
    SD --> SI
    SI --> SA
```

As mentioned above, we store signed data content type (`id-signedData`) in `encryptedContent`
([EncryptedContentInfo](#encryptedcontentinfo)).

```asn1
SignedData ::= SEQUENCE {
  version                CMSVersion,
  digestAlgorithms       DigestAlgorithmIdentifiers,
  encapContentInfo       EncapsulatedContentInfo,
  certificates       [0] IMPLICIT CertificateSet OPTIONAL,
  crls               [1] IMPLICIT RevocationInfoChoices OPTIONAL, -- unused
  signerInfos            SignerInfos }

DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
SignerInfos                ::= SET OF SignerInfo
```

| Field              | Value                                                                         |
|--------------------|-------------------------------------------------------------------------------|
| `version`          | 3 (following UA RFC 5652)                                                     |
| `digestAlgorithms` | `{ Kupyna-256 (1.2.804.2.1.1.1.1.2.2.1)}`                                     |
| `certificates`     | `{ Cert_sig }` (sender's signing certificate, [4.2](#42-certificate-profile)) |
| `signerInfos`      | exactly one                                                                   |

#### EncapsulatedContentInfo

```asn1
EncapsulatedContentInfo ::= SEQUENCE {
  eContentType           ContentType,
  eContent           [0] EXPLICIT OCTET STRING OPTIONAL }
```

| Field                           | Value                                  |
|---------------------------------|----------------------------------------|
| `encapContentInfo.eContentType` | `id-data`                              |
| `encapContentInfo.eContent`     | `DER(Payload)` ([5.6.4](#564-payload)) |

#### SignerInfo

```asn1
SignerInfo ::= SEQUENCE {
  version                CMSVersion,
  sid                    SignerIdentifier,
  digestAlgorithm        DigestAlgorithmIdentifier,
  signedAttrs        [0] IMPLICIT SignedAttributes OPTIONAL,
  signatureAlgorithm     SignatureAlgorithmIdentifier,
  signature              SignatureValue,
  unsignedAttrs      [1] IMPLICIT UnsignedAttributes OPTIONAL } -- unused

SignerIdentifier ::= CHOICE {
  issuerAndSerialNumber      IssuerAndSerialNumber,
  subjectKeyIdentifier   [0] SubjectKeyIdentifier }

SignatureValue ::= OCTET STRING
```

| Field                           | Value                                                                                                                             |
|---------------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `SignerInfo.version`            | 3 (following UA RFC 5652)                                                                                                         |
| `SignerInfo.sid`                | `subjectKeyIdentifier [0]` = `SKI(Cert_sig)` ([4.3](#43-subject-key-identifier-ski)), 32 B                                        |
| `SignerInfo.digestAlgorithm`    | `{ Kupyna-256 (1.2.804.2.1.1.1.1.2.2.1)}`                                                                                         |
| `SignerInfo.signatureAlgorithm` | `Dstu4145WithDstu7564(256)pb` (1.2.804.2.1.1.1.1.3.6.1.1)                                                                         |
| `SignerInfo.signature`          | DSTU 4145 signature (64 B, [5.12.6](#5126-byte-layouts)) for `Kupyna-256(DER(signedAttrs))` ([5.2.8](#528-sign-message-signhash)) |

#### SignedAttributes

The `SignerInfo.signedAttrs` is an array of attributes of the following format:

```asn1
SignedAttributes ::= SET SIZE (1..MAX) OF Attribute
Attribute ::= SEQUENCE {
  attrType               OBJECT IDENTIFIER,
  attrValues             SET OF AttributeValue }
```

It MUST contain the following 3 items (DER-sorted on encoding):

| # | Field        | Value                                                                                                                                                                                                 |
|---|--------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 0 | `attrType`   | 1.2.840.113549.1.9.3 (id-contentType)                                                                                                                                                                 |
| 0 | `attrValues` | id-data                                                                                                                                                                                               |
| 1 | `attrType`   | 1.2.840.113549.1.9.5 (id-signingTime)                                                                                                                                                                 |
| 1 | `attrValues` | UTCTime if 1950–2049, else GeneralizedTime                                                                                                                                                            |
| 2 | `attrType`   | 1.2.840.113549.1.9.4 (id-messageDigest)                                                                                                                                                               |
| 2 | `attrValues` | OCTET STRING(digest), 32 bytes: `Kupyna-256(DER(Payload))`, i.e. over the value octets of `eContent` without its OCTET STRING tag and length, see [EncapsulatedContentInfo](#encapsulatedcontentinfo) |

**What is signed.** The signature covers the three attributes above, DER-encoded as a plain `SET OF` (first byte
`31`). Inside `SignerInfo` the same attributes are tagged `[0] IMPLICIT` (first byte `A0`); that tag is replaced by
`31` before hashing, on both sides. The `SignerInfo.signature` is the DSTU 4145 signature over `Kupyna-256` of this
`SET OF` encoding ([5.2.8](#528-sign-message-signhash), [5.12.6](#5126-byte-layouts)).

### 5.6.4 Payload

Payload is the signed content of a message. The sender builds it and signs it in `SignedData`
([5.6.3](#563-signeddata)), while the recipient sees it only after decryption.

```asn1
Payload ::= SEQUENCE {
  version      INTEGER (1),
  suiteId      INTEGER (1),
  messageId    MessageID,
  from         UserID,
  to           SEQUENCE SIZE (1..MAX) OF UserID,
  date         GeneralizedTime,
  subject      UTF8String,
  body         Body,
  attachments  SEQUENCE OF AttachmentRef }
```

| Field       | Value                                                                                                                  |
|-------------|------------------------------------------------------------------------------------------------------------------------|
| `version`   | `1` (MUST equal `OuterHeader.version`, [5.6.1](#561-outerenvelope))                                                    |
| `suiteId`   | `1` (MUST equal `OuterHeader.suiteId`)                                                                                 |
| `messageId` | `random(16)` (MUST equal `OuterHeader.messageId`)                                                                      |
| `from`      | `UserID` ([4.4](#44-userid)) (MUST equal the `UserID` of `Cert_sig` in `SignedData`)                                   |
| `to`        | `SEQUENCE OF UserID` (MUST have at least 1)                                                                            |
| `date`      | `GeneralizedTime` `YYYYMMDDHHMMSSZ` (MUST equal the `id-signingTime` attribute, [SignedAttributes](#signedattributes)) |
| `subject`   | UTF-8 text                                                                                                             |

#### Body

```asn1
Body ::= SEQUENCE {
  mediaType    UTF8String,
  content      OCTET STRING }
```

| Field            | Value                         |
|------------------|-------------------------------|
| `body.mediaType` | `"text/plain; charset=utf-8"` |
| `body.content`   | UTF-8 text                    |

#### AttachmentRef

The `attachments` field contains the list of `AttachmentRef`, and MAY be empty.

```asn1
AttachmentRef ::= SEQUENCE {
  index        INTEGER (0..MAX),
  blobId       BlobID,
  name         UTF8String,
  mediaType    UTF8String,
  size         INTEGER,
  key          OCTET STRING (SIZE (32)),
  iv           OCTET STRING (SIZE (32)),
  blobHash     OCTET STRING (SIZE (32)) }
```

| Field                      | Value                                                                                                                       |
|----------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| `attachments[i].index`     | (MUST start at 0)                                                                                                           |
| `attachments[i].blobId`    | `random(16)` (name of the encrypted blob on the server; MUST equal `OuterHeader.blobIds[i]`, [5.6.1](#561-outerenvelope))   |
| `attachments[i].name`      | UTF-8 text                                                                                                                  |
| `attachments[i].mediaType` | MIME type of the file, e.g. `"application/pdf"`                                                                             |
| `attachments[i].size`      | plaintext size in bytes                                                                                                     |
| `attachments[i].key`       | `K_i = random(32)` (Kalyna-256/256 key of this attachment)                                                                  |
| `attachments[i].iv`        | `IV_i = random(32)` (CFB IV of this attachment)                                                                             |
| `attachments[i].blobHash`  | `Kupyna-256(encrypted blob)` (binds the blob to the signature; checked before decryption, [5.8.1](#581-verification-order)) |

### 5.6.5 Attachments

Each attachment (if present) is encrypted as `Kalyna-256/256-CFB(K_i, IV_i, file_i)` (the same mode as for
[EncryptedContentInfo](#encryptedcontentinfo), `q = 256`), and submitted to the server in addition to `OuterEnvelope`
([5.7](#57-sending-protocol)). Each attachment MUST have an `AttachmentRef` entry in the
`attachments` list of the message payload, where all additional information is defined (including `K_i` and `IV_i`). The
same blob is thus referenced twice: from the top by `OuterHeader.blobIds[i]` ([5.6.1](#561-outerenvelope)) and from the
bottom by `attachments[i].blobId` ([5.6.4](#564-payload)), and the two MUST be equal.

## 5.7 Sending protocol

Assume the User holds a valid session token ([5.5](#55-authentication)) and sends it with every request. Then, to send a
message, the user runs the protocol below. Note that during the protocol, we generate any randomness of `n` bytes in the
following way (`Token.Random` is [5.2.10](#5210-get-random-bytes-randomn)):

```
random(n) = Token.Random(n) ⊕ Host_DRBG.Generate(n)
```

Using such an approach, we ensure that if the randomness from the token is weak, combining it with the host randomness
may increase the resulting entropy.

```mermaid
sequenceDiagram
    participant T as Token
    actor C as User
    participant S as Server
    Note over T, C: Open the session and log in to the token (C_Login)
    C ->> C: Compose (to, subject, body, files)
    C ->> S: Lookup of {to} ∪ {self}
    S -->> C: Cert_sig, Cert_enc of each recipient
    C ->> C: Validate certificates
    C ->> T: Random(16)
    T -->> C: r
    C ->> C: messageId = r ⊕ Host_DRBG(16)

    loop each attachment i
        C ->> T: Random(16), Random(32), Random(32)
        T -->> C: r1, r2, r3
        C ->> C: blobId_i, K_i, IV_i = r1, r2, r3 ⊕ Host_DRBG
        C ->> C: blob_i = Kalyna-CFB(K_i, IV_i, file_i), blobHash_i = Kupyna-256(blob_i)
    end

    C ->> C: Build Payload, eContent = DER(Payload)
    C ->> C: Build signedAttrs, h = Kupyna-256(DER(signedAttrs as SET OF))
    C ->> T: FindKey(CKO_PRIVATE_KEY, SKI(Cert_sig))
    T -->> C: hSkSig
    C ->> T: Sign(hSkSig, h)
    T -->> C: signature
    C ->> C: SignedData with signerInfos[0].signature = signature
    C ->> T: Random(32), Random(32), Random(64)
    T -->> C: r1, r2, r3
    C ->> C: CEK, IV, UKM = r1, r2, r3 ⊕ Host_DRBG
    C ->> C: ct = Kalyna-CFB(CEK, IV, DER(SignedData))
    C ->> T: ImportCEK(CEK)
    T -->> C: hCek
    C ->> C: Wipe CEK from memory
    C ->> T: GenerateEphemeral()
    T -->> C: hEphPublic, hEphPrivate
    C ->> T: PublicPoint(hEphPublic)
    T -->> C: E (token format)
    C ->> C: E to compressed little-endian for originatorKey, fresh ukm

    loop each recipient R, sender included
        C ->> C: PK_R from Cert_enc(R) to token point format
        C ->> T: DeriveKEK(hEphPrivate, PK_R, ukm, ROLE_WRAP)
        T -->> C: hKek
        C ->> T: WrapCEK(hKek, hCek)
        T -->> C: wrapped_R
        C ->> T: Destroy(hKek)
    end

    C ->> T: Destroy(hCek), Destroy(hEphPrivate), Destroy(hEphPublic)
    C ->> C: Build EnvelopedData, ContentInfo, OuterHeader, OuterEnvelope
    C ->> S: OuterEnvelope + blob_i
    S -->> C: Accepted
```

Note that `Validate certificates` includes validating each recipient's public point `PK_R` from `Cert_enc`
([5.11](#511-public-point-validation)) before it is passed to `DeriveKEK`. A recipient whose point is invalid is not
sent to.

`Validate certificates` also binds the returned certificates to the requested identity. For every looked-up `UserID`
the sender MUST check that `Kupyna-256(DER(SPKI(Cert_sig)))` equals that `UserID` ([4.4](#44-userid)) and that the
subject `UID` of `Cert_enc` equals it as well ([4.2](#42-certificate-profile)). Both certificates are CA-signed, so the
server cannot forge them, but without these checks it could return another user's genuine pair and the message would be
encrypted to the wrong key. On any mismatch the message is not sent.

The server MUST keep every accepted `messageId` for the duplicate window `T_dup` ([5.12.1](#5121-sizes-and-times))
and MUST reject a submission whose `messageId` is already in that set. The `messageId` lives inside the signed `Payload`
(check 8, [5.8.1](#581-verification-order)), so a message received by one user cannot be re-encrypted and resubmitted
under a new id. A rejected duplicate from a different authenticated user than the original submitter is a security
event and MUST be logged. The same submission repeated by the original submitter (a retry) is answered `Accepted`
without storing a second copy.

The server MUST check on submission that `recipientEncryptedKeys` ([RecipientEncryptedKeys](#recipientencryptedkeys))
and `OuterHeader.recipients` name the same users: exactly one entry per listed `UserID`, whose `rid` is the `rKeyId`
with the SKI ([4.3](#43-subject-key-identifier-ski)) of that user's `Cert_enc` in the directory, and no other entry.
A mismatch is a malformed submission and is rejected. Recipients therefore
need no check of their own beyond their own entry (check 2, [5.8.1](#581-verification-order)).

Blobs have no lifetime of their own. The client submits `OuterEnvelope` first; the server records the `blobIds` it
declares ([5.6.1](#561-outerenvelope)) and accepts a blob upload only for one of those ids and only while the message
exists. The server lists a message to its recipients only once every declared blob has been uploaded, at once when
none is declared. Blobs are deleted together with their message when the TTL expires, whether or not every declared
blob was uploaded.

## 5.8 Receiving protocol

Assume the User holds a valid session token ([5.5](#55-authentication)) and sends it with every request. Then, to
receive a message, the user runs the protocol below. Note that the user MUST reject the message if any step or
validation fails
([5.8.1](#581-verification-order)). By default, it is assumed that all DERs and constants MUST be verified according to
the specifications in present document ([5.12](#512-parameters-and-constants)).

```mermaid
sequenceDiagram
    participant T as Token
    actor C as User
    participant S as Server
    Note over T, C: Open the session and log in to the token (C_Login)
    C ->> T: FindKey(CKO_PRIVATE_KEY, SKI(Cert_enc))
    T -->> C: hSkEnc
    C ->> S: Fetch mailbox
    S -->> C: OuterEnvelope list

    loop each OuterEnvelope
        C ->> C: Find own entry with rid = SKI(Cert_enc)
        C ->> C: Validate E (on curve, not infinity, order n)
        C ->> C: E to token point format, ukm = kari.ukm
        C ->> T: DeriveKEK(hSkEnc, E, ukm, ROLE_UNWRAP)
        T -->> C: hKek
        C ->> T: UnwrapCEK(hKek, wrapped_own)
        T -->> C: CEK
        C ->> T: Destroy(hKek)
        C ->> C: DER(SignedData) = Kalyna-CFB-decrypt(CEK, IV, ct), wipe CEK
        C ->> C: Validate sender's Cert_sig and verify issuance by CA
        C ->> S: Lookup of Payload.from
        S -->> C: Sender's Cert_sig, Cert_enc
        C ->> C: Verify received Cert_sig = sender's Cert_sig from SignedData
        C ->> C: Verify messageDigest = Kupyna-256(eContent)
        C ->> C: Verify DSTU 4145 signature over signedAttrs with sender's Cert_sig key
        C ->> C: Verify: from = UserID(Cert_sig), Payload = OuterHeader,<br/>recipients contains our UserID, date window
    end

    opt User opens attachment i
        C ->> S: Fetch blob by attachments[i].blobId
        S -->> C: blob_i
        C ->> C: Verify Kupyna-256(blob_i) = blobHash_i
        C ->> C: file_i = Kalyna-CFB-decrypt(K_i, IV_i, blob_i), wipe K_i
    end
```

### 5.8.1 Verification order

| #  | Check                                                                                                                                                                                                 | On failure                                                         |
|----|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------|
| 1  | DER well-formed; known `version` and `suiteId`; algorithms exactly as in present document                                                                                                             | REJECTED                                                           |
| 2  | Own `rid` present; `E` valid ([5.11](#511-public-point-validation))                                                                                                                                   | REJECTED                                                           |
| 3  | `DeriveKEK` ([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)) + `UnwrapCEK` ([5.2.13](#5213-unwrap-content-encryption-key-unwrapcekhkek-wrapped)) succeed (wrap check value) | REJECTED                                                           |
| 4  | Decrypted content is a well-formed `SignedData`                                                                                                                                                       | REJECTED                                                           |
| 5  | `Cert_sig` in SignedData passes path validation to the pinned CA ([4.5](#45-ca))                                                                                                                      | INVALID                                                            |
| 6  | Signature valid under the public key of the carried `Cert_sig`, whose SKI equals `SignerInfo.sid`; `messageDigest` matches `eContent`                                                                 | INVALID                                                            |
| 7  | `Payload.from` = `UserID` of `Cert_sig` ([4.4](#44-userid))                                                                                                                                           | INVALID                                                            |
| 8  | `Payload.version`, `suiteId`, `messageId` = outer values ([5.6.1](#561-outerenvelope)); `date` = `signingTime`; `to ∪ {from}` = outer `recipients`; `blobId`s in index order = outer `blobIds`        | INVALID                                                            |
| 9  | Own `UserID` in outer `recipients`                                                                                                                                                                    | INVALID                                                            |
| 10 | `Payload.date` in [now − TTL − skew, now + skew] ([5.12.1](#5121-sizes-and-times))                                                                                                                    | INVALID                                                            |
| 11 | Sender's `Cert_sig` is in the directory ([4.6](#46-certificate-management)) (lookup no older than `T_dir`, [5.12.1](#5121-sizes-and-times))                                                           | SENDER_REVOKED (or UNKNOWN_STATUS if the directory is unreachable) |
| 12 | `(from, messageId)` not accepted before within `T_dup` ([5.12.1](#5121-sizes-and-times)); the client SHOULD keep accepted pairs for `T_dup` across sessions                                           | DUPLICATE (dropped silently)                                       |
| —  | All checks passed                                                                                                                                                                                     | VALID                                                              |
|    |                                                                                                                                                                                                       |                                                                    |

Attachments: `H(blob)` MUST equal `blobHash` ([AttachmentRef](#attachmentref)) before decryption; otherwise the
attachment is rejected.

## 5.9 Key derivation

According to `Dstu7564kdf` we leverage the KDF protocol on the basis of DSTU ISO/IEC 11770-3. The token computes it
inside `C_DeriveKey` with `CKD_KUPYNA256_KDF`
([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)). Expect the same 32-byte KEK on the
sender and the recipient side.

Using the private key `d` of one side and the public key `P` of another side we compute a shared secret `K = d·h·P`,
where `h` is a cofactor (4 for the m = 257 curve). Taking `Z` as the x-coordinate of `K` and `ZZ` as `Z` serialized
in exactly ⌈m/8⌉ = 33 bytes (big-endian, [5.12.6](#5126-byte-layouts)), we put a 256-bit key encryption key
`KEK = Kupyna-256(ZZ ‖ 00 00 00 01 ‖ DER(SharedInfo))` where `00 00 00 01` is the KDF counter.

The `SharedInfo` adds context to the KDF input:

```asn1
SharedInfo ::= SEQUENCE {
  keyInfo      AlgorithmIdentifier,
  entityUInfo  [0] EXPLICIT OCTET STRING OPTIONAL,
  suppPubInfo  [2] EXPLICIT OCTET STRING }
```

The `keyInfo` is `{ id-dstu7624-wrap, NULL }`, the algorithm the KEK is for. The `entityUInfo` is the 64-byte UKM
(`kari.ukm`, [KeyAgreeRecipientInfo](#keyagreerecipientinfo)), so the same key pair gives a different KEK for every
message. The `suppPubInfo` is the KEK length in bits as 4 bytes, `00 00 01 00` (256).

## 5.10 Key wrap

The CEK is wrapped for each recipient with `Dstu7624Wrap`, the key-wrap algorithm of the UA RFC 5652 profile (Order
No. 687, section 4, items 15 and 16), identified by `id-dstu7624-wrap` ([5.12.2](#5122-object-identifiers)). The token
implements it as `CKM_KALYNA_WRAP` ([5.2.12](#5212-wrap-content-encryption-key-wrapcekhkek-hcek),
[5.2.13](#5213-unwrap-content-encryption-key-unwrapcekhkek-wrapped)). Any other implementation must match the
definition below.

```
ICV   = CMAC(CEK, KEK)              -- Kalyna-256/256-CMAC-256, 32 bytes
TEMP1 = E(CEK ‖ ICV, KEK, IV)       -- IV: fresh 32 random bytes
TEMP2 = IV ‖ TEMP1                  -- 96 bytes
RES   = E(REV(TEMP2), KEK, IV1)     -- REV reverses the byte order; IV1 is the constant from the order
```

`E` is Kalyna-256/256 in the CFB mode of [EncryptedContentInfo](#encryptedcontentinfo); `KEK` comes from
[5.9](#59-key-derivation). `RES` is the 96-byte `encryptedKey` ([RecipientEncryptedKeys](#recipientencryptedkeys)):
32 (IV) + 32 (CEK) + 32 (CMAC), no padding. Unwrap inverts the steps: decrypt under `IV1`, reverse, split off `IV`,
decrypt under `IV`, split `CEK` and `ICV`, recompute `CMAC(CEK, KEK)` and compare. A mismatch MUST fail; the token
reports it as `CKR_WRAPPED_KEY_INVALID` and the message is REJECTED (check 3, [5.8.1](#581-verification-order)). The
value of `IV1` is listed in [5.12.4](#5124-fixed-field-values).

## 5.11 Public point validation

Every public point received from another party is validated by the receiving side before it is passed to the token or
used in a signature verification:

- The recipient validates `E` from `originatorKey` (check 2 in [5.8.1](#581-verification-order));
- The sender validates each recipient's `PK_R` from `Cert_enc` ([5.7](#57-sending-protocol));
- The CA validates `PK_sig` and `PK_enc` of a certification request before it checks the signatures over them or
  encrypts to `PK_enc` ([5.3.5](#535-pkiresponse-with-the-challenge)).

A point `P = (x, y)` on the m = 257 curve ([4.2](#42-certificate-profile)) is valid if and only if:

1. `P` is not the point at infinity;
2. `x` and `y` are elements of GF(2^257), at most 257 bits each;
3. `P` satisfies the curve equation `y² + x·y = x³ + A·x² + B`;
4. `n·P` is the point at infinity, where `n` is the order of the base point; this excludes points with a component in
   the small subgroup of order `h = 4`.

A compressed point ([4.2](#42-certificate-profile)) is decompressed first, the decompression in turn succeeds only for a
point on the curve, so check 3 reduces to a successful decompression, and check 4 still applies. The checks are made by
the client or the CA software itself. The token's own rejection of invalid
points ([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role), [3.1.2](#312-users-token)) is a
second line of defense. A point that fails validation is a malformed structure: the message is
REJECTED ([5.8.1](#581-verification-order)), the recipient is not sent to, or the enrolment is rejected.

## 5.12 Parameters and constants

### 5.12.1 Sizes and times

| Parameter                               | Value                   |
|-----------------------------------------|-------------------------|
| TTL (used in the `date` check)          | 24 h                    |
| Challenge validity                      | 60 s                    |
| `T_session` (session token lifetime)    | 12 h (default)          |
| `T_idle` (session idle limit)           | 15 min                  |
| `T_inactive` (user inactivity limit)    | 90 days                 |
| `N_fail` (failed authentications)       | 5                       |
| `T_fail` (gap between counted failures) | 15 min                  |
| `T_cooldown` (cooldown of a `UserID`)   | 15 min                  |
| `K_session` (token MAC key)             | 32 B, server DRBG       |
| `SessionTokenBody.nonce`                | 16 B random             |
| `SessionToken.mac`                      | 32 B (Kupyna-256-KMAC)  |
| Clock skew tolerance                    | 5 min                   |
| Maximum clock offset from the server    | 1 h                     |
| `T_dir` (max age of a directory lookup) | TBD                     |
| `T_dup` (duplicate `messageId` window)  | TTL + skew (24 h 5 min) |
| CEK / attachment key                    | 32 B (Kalyna-256/256)   |
| IV (CFB)                                | 32 B                    |
| CFB feedback width `q`                  | 256 bits (full block)   |
| KEK                                     | 32 B                    |
| UKM (`entityUInfo`)                     | 64 B                    |
| Wrapped CEK (`encryptedKey`)            | 96 B                    |
| Raw DSTU 4145 signature from the token  | 64 B, as on the wire    |
| Signature on the wire                   | 64 B, `r` LE ‖ `s` LE   |
| Digest to field element                 | little-endian, 256 bits |
| Compressed public point (m = 257)       | 33 B, little-endian     |
| `ZZ` (KDF input, x-coordinate of `K`)   | 33 B, big-endian        |
| SKI, UserID                             | 32 B                    |
| `messageId`, `blobId`                   | 16 B                    |
| `enrolmentId`                           | 16 B, from the code     |
| One-time enrolment code                 | 16 B random (128 bits)  |
| CMC `transactionId`, `senderNonce`      | 16 B random             |
| POP proof value `y`                     | 32 B random             |
| `identityProofV2.witness`, `thePOP`     | 32 B (Kupyna-256-KMAC)  |
| `T_invite` (whole enrolment lifetime)   | at most 7 days          |
| Certificate `serialNumber`              | 128-bit random          |

### 5.12.2 Object identifiers

| Name                                            | OID                         |
|-------------------------------------------------|-----------------------------|
| `Dstu4145WithDstu7564(256)pb`                   | 1.2.804.2.1.1.1.1.3.6.1.1   |
| DSTU 4145 named curve m = 257, polynomial basis | 1.2.804.2.1.1.1.1.3.1.1.2.6 |
| Kupyna-256 (`id-Dstu7564-256`)                  | 1.2.804.2.1.1.1.1.2.2.1     |
| Kupyna-256-KMAC (DSTU 7564 keyed mode)          | 1.2.804.2.1.1.1.1.2.2.4     |
| `id-Dstu7624cfb(256)` (Kalyna-256/256-CFB)      | 1.2.804.2.1.1.1.1.1.3.3.2   |
| `id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme` | 1.2.804.2.1.1.1.1.3.7       |
| `id-dstu7624-wrap` (`Dstu7624Wrap`)             | 1.2.804.2.1.1.1.1.1.3.11    |
| `id-signedData`                                 | 1.2.840.113549.1.7.2        |
| `id-envelopedData`                              | 1.2.840.113549.1.7.3        |
| `id-contentType`                                | 1.2.840.113549.1.9.3        |
| `id-messageDigest`                              | 1.2.840.113549.1.9.4        |
| `id-signingTime`                                | 1.2.840.113549.1.9.5        |
| `id-data`                                       | 1.2.840.113549.1.7.1        |
| `id-ce-subjectKeyIdentifier`                    | 2.5.29.14                   |
| `id-ce-keyUsage`                                | 2.5.29.15                   |
| `id-ce-basicConstraints`                        | 2.5.29.19                   |
| `id-ce-cRLNumber`                               | 2.5.29.20                   |
| `id-ce-cRLReasons` (`reasonCode`)               | 2.5.29.21                   |
| `id-ce-authorityKeyIdentifier`                  | 2.5.29.35                   |
| `extensionRequest` (PKCS #9)                    | 1.2.840.113549.1.9.14       |
| `id-cct-PKIData` (CMC)                          | 1.3.6.1.5.5.7.12.2          |
| `id-cct-PKIResponse` (CMC)                      | 1.3.6.1.5.5.7.12.3          |
| `id-cmc-identification`                         | 1.3.6.1.5.5.7.7.2           |
| `id-cmc-transactionId`                          | 1.3.6.1.5.5.7.7.5           |
| `id-cmc-senderNonce`                            | 1.3.6.1.5.5.7.7.6           |
| `id-cmc-recipientNonce`                         | 1.3.6.1.5.5.7.7.7           |
| `id-cmc-encryptedPOP`                           | 1.3.6.1.5.5.7.7.9           |
| `id-cmc-decryptedPOP`                           | 1.3.6.1.5.5.7.7.10          |
| `id-cmc-statusInfoV2`                           | 1.3.6.1.5.5.7.7.25          |
| `id-cmc-identityProofV2`                        | 1.3.6.1.5.5.7.7.34          |
| `id-at-commonName` (`CN`)                       | 2.5.4.3                     |
| `userId` (`UID`, RFC 4519)                      | 0.9.2342.19200300.100.1.1   |

The curve OID is the registered DSTU 4145 named-curve OID, which UAPKI and the DIAMOND 2000 token know; one OID serves
certificates and the token's `CKA_EC_PARAMS` (5.2.1). The signature algorithm keeps its own arc
(`Dstu4145WithDstu7564(256)pb`). Earlier drafts named the curve `1.2.804.2.1.1.1.1.3.6.1.1.2.6`, which UAPKI does not
define and the token refuses as an unknown curve; certificates issued with it no longer validate, so
a CA created before the change has to be created again and its users enrolled again.

### 5.12.3 Strings and labels

| Constant                       | Value                                                          |
|--------------------------------|----------------------------------------------------------------|
| `AuthTBS.context`              | `"MAIL-AUTH-v1"`                                               |
| `InviteBody.context`           | `"MAIL-INVITE-v1"`                                             |
| `enrolmentId` derivation label | `"MAIL-ENROL-ID-v1"` (UTF-8, no terminator)                    |
| `SessionTokenBody.context`     | `"MAIL-SESSION-v1"`                                            |
| TLS exporter label             | `"EXPORTER-Channel-Binding"`, empty context, 32 B (RFC 9266)   |
| `body.mediaType`               | `"text/plain; charset=utf-8"`                                  |
| Token label                    | not set: the manufacturer's stays (5.2.2)                      |
| Key / certificate labels       | `"mail-sig"`, `"mail-enc"`; ephemeral pair `"mail-eph"`        |
| UserID text form               | base32, lowercase, no padding                                  |
| Enrolment code text form       | base32, lowercase, no padding (26 characters)                  |
| CMC `identification`           | `enrolmentId` in base32, lowercase, no padding (26 characters) |
| CA subject                     | `CN=<org> Mail CA`                                             |
| User subject                   | `UID=<UserID base32>, CN=<display name>`                       |

### 5.12.4 Fixed field values

| Field                                                         | Value                                                                                                        |
|---------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| `OuterHeader.version`, `Payload.version`                      | 1                                                                                                            |
| `OuterHeader.suiteId`, `Payload.suiteId`                      | 1                                                                                                            |
| `EnvelopedData.version`                                       | 2                                                                                                            |
| `KeyAgreeRecipientInfo.version`                               | 3                                                                                                            |
| `SignedData.version`                                          | 3                                                                                                            |
| `SignerInfo.version`                                          | 3                                                                                                            |
| Certificate `version`                                         | v3                                                                                                           |
| CRL `version`                                                 | v2                                                                                                           |
| `basicConstraints`                                            | users: `cA = FALSE`; CA: `cA = TRUE, pathLen = 0`                                                            |
| `keyUsage`                                                    | `Cert_sig`: `digitalSignature`; `Cert_enc`: `keyAgreement`; CA: `keyCertSign, cRLSign`                       |
| `DSTU4145Params`                                              | `namedCurve` only, no `dke`                                                                                  |
| `AlgorithmIdentifier.parameters` for signature and digest     | absent (Order No. 1236/5/453: signed data 1.11, 4.3.5; certificate 3.6)                                      |
| `AlgorithmIdentifier.parameters` for `originatorKey` and wrap | `NULL` (Order No. 687)                                                                                       |
| `Dstu7624Parameters`                                          | `{ iv = 32 random bytes }`; `q` is not encoded, fixed at 256 by Order No. 687                                |
| `SharedInfo.keyInfo`                                          | `{ id-dstu7624-wrap, NULL }`                                                                                 |
| `SharedInfo.suppPubInfo`                                      | `00 00 01 00` (256 bits)                                                                                     |
| KDF counter                                                   | `00 00 00 01`                                                                                                |
| CMC body part IDs                                             | fixed per message ([5.3.3](#533-cmc-messages)); `tcr` (PKCS #10, `PK_sig`) `10`, `crm` (CRMF, `PK_enc`) `11` |
| CMC `proofAlgID`, `witnessAlgID`                              | Kupyna-256                                                                                                   |
| CMC `macAlgID`, `thePOPAlgID`                                 | Kupyna-256-KMAC                                                                                              |
| `DER(SharedInfo)` length                                      | 95 B with UKM, 27 B without                                                                                  |
| `IV1` (`Dstu7624Wrap` outer IV, Order No. 687 item 15)        | `6973271D6E611D06616715046C65504C2020004F6D68011F65610C0C73734714` (hex, as serialized)                      |
| Cofactor `h` (m = 257 curve)                                  | 4                                                                                                            |
| `EC_PARAMS` (DER of the curve OID, 5.12.2)                    | `06 0D 2A 86 24 02 01 01 01 01 03 01 01 02 06`                                                               |
| Server TLS                                                    | TLS 1.3 only (RFC 9846); ECDSA P-384 end-entity certificate pinned by the client; no 0-RTT                   |

### 5.12.5 PKCS #11 constants (sisp11 v1.12, `pkcs11t-ua.h`)

These identifiers are vendor extensions in the sisp11 header `pkcs11t-ua.h` (not part of OASIS PKCS #11 v3.2). All are
offsets from the `*_VENDOR_DEFINED` base `0x80000000`.

| Constant                            | Meaning                                                            | Value        |
|-------------------------------------|--------------------------------------------------------------------|--------------|
| `CKK_DSTU4145`                      | DSTU 4145 key type                                                 | `0x80420131` |
| `CKK_KALYNA_BLOCK256`               | Kalyna 256-bit block secret key type                               | `0x80420113` |
| `CKM_DSTU4145_KEY_PAIR_GEN`         | DSTU 4145 key pair generation                                      | `0x80420042` |
| `CKM_DSTU4145`                      | DSTU 4145 signature of a precomputed hash                          | `0x80420031` |
| `CKM_DSTU4145_ECDH_COFACTOR_DERIVE` | Cofactor ECDH key derivation                                       | `0x80420044` |
| `CKD_KUPYNA256_KDF`                 | Kupyna-256 KDF (`Dstu7564kdf`) for `C_DeriveKey`                   | `0x80420212` |
| `CKM_KALYNA_WRAP`                   | `Dstu7624Wrap` key wrap of the UA RFC 5652 profile (Order No. 687) | `0x80420017` |

### 5.12.6 Byte layouts

The signature algorithm OID `1.2.804.2.1.1.1.1.3.6.1.1` ([5.12.2](#5122-object-identifiers)) is registered as the
Little-Endian encoding format of DSTU 4145 (Requirements for the structure of OIDs, Minjust/SSSCIP Order No. 1236/5/453
with the 2017 amendments). Therefore, every field element, point and signature value in this document is serialized the
least significant byte first, with one exception: `ZZ` in the KDF input (below).

#### Curve point

Any curve point should be compressed per DSTU 4145-2002, 6.9.

- The least significant bit of `x` is replaced by the trace of `y/x`.
- The point with `x = 0` is encoded as zero.
- The size is 33 bytes = ⌈257/8⌉, little-endian, bit 256 in the last byte.

Carried as an OCTET STRING inside the BIT STRING of `subjectPublicKey` ([4.2](#42-certificate-profile)) and of
`originatorKey.publicKey` ([OriginatorIdentifierOrKey](#originatoridentifierorkey)).

#### Signature

We encode signature according to DSTU 4145-2002, 5.10: form `D = S ‖ R` with each half padded to `L_D / 2`, where
`L_D = 512` bits (64 bytes) for our curve (5.7). Then we serialize it as little-endian: bytes 0–31 are `r`, least
significant byte first; bytes 32–63 are `s`, least significant byte first.

Signature is carried:

- in X.509 and CRL `signatureValue` as a BIT STRING (0 unused bits) encapsulating a DER OCTET STRING of the 64 bytes;
- in CMS `SignerInfo.signature` ([5.6.3](#563-signeddata)) as the 64 bytes directly (`SignatureValue` is already an
  OCTET STRING, no second wrapping);
- in the authentication response ([5.5](#55-authentication)) as the 64 bytes directly.

#### Digest to field element

The bytes-to-coefficients mapping follows 5.9 and the Little-Endian rule:

1. Number the 256 digest bits so that bit `i` of byte `j` is `H_{8j+i}`, and byte 0 holds `H_0 … H_7`.
2. Set `x_i = H_i` for `i = 0 ... 255` and `x_256 = 0`.
3. If the element is zero, use 1 instead.

An implementation that holds `H` as a big-endian integer obtains the same element by reversing
the 32 bytes before converting.

Note that this conversion exists only inside the signature algorithm. Everywhere else in this document a digest is a
plain byte string: `messageDigest`, `blobHash`, SKI and UserID are compared byte for byte and never reversed.

#### ZZ in KDF input

`ZZ` in the KDF input ([5.9](#59-key-derivation)) is the one big-endian value of this document: the 33 bytes of the
x-coordinate most significant first, as the UAPKI library hashes it. The token's `CKD_KUPYNA256_KDF`
([5.2.9](#529-derive-key-encryption-key-derivekekhprivate-point-ukm-role)) agrees: checked on a DIAMOND 2000
(firmware 8.5) against this KDF in software.

# 6. Assumptions and known problems

The following are accepted for v0.1. The protocol above does not address them; they are recorded here so that they are
not mistaken for omissions.

## 6.1 The server cannot verify who submitted a message

Nothing outside the ciphertext is signed and `OuterHeader` carries no sender. The server attributes a submission to the
authenticated session and detects a resubmission by `messageId` ([5.7](#57-sending-protocol)), but it cannot prove
that the submitter is the author. A party that obtains the ciphertext of a message before its real sender submits it
is accepted as the submitter. Recipients are not affected: they verify authorship from the inner signature.

## 6.2 Decrypted content is parsed before its signature is verified

Kalyna CFB provides no integrity. The recipient parses the decrypted `SignedData` (check 4) before the signature over
it is verified (check 6, [5.8.1](#581-verification-order)). The parser therefore runs on bytes controlled by an
authenticated sender, or by a server that altered stored ciphertext. The protocol gives the recipient no way to reject
altered ciphertext before parsing and relies on the parser being robust against malformed input.

## 6.3 Certificate lifetimes are not reconciled with message and app lifetimes

A certificate is valid only at the moment it is checked ([4.6](#46-certificate-management)). A message signed shortly
before `Cert_sig` expires becomes INVALID for recipients who fetch it after the expiry, within the TTL. `UserID` is
derived from the signing key, so renewing a user's certificates with new keys changes the user's identity. `CA_root`
and the server's TLS certificate are held by every client in advance, so replacing either requires delivering the new
one to every client. Renewal of user
certificates, rotation of `CA_root` and of the TLS certificate, and the maximum lifetime of a key pair are not defined
in this document and are left to the implementation.

## 6.4 Anyone who knows a UserID can keep it in cooldown

A challenge is issued for any `UserID` without a session ([5.5](#55-authentication)), so anyone who knows a `UserID` can
send `N_fail` bad responses and put it in cooldown for `T_cooldown` ([5.5.2](#552-failed-authentications)), and repeat
that to keep the user out. The limit per client IP address of the server API slows this down but does not stop it from
many addresses.
