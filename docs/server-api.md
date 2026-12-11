# Server API v1

This document defines how the clients, the CA and the server exchange the structures of the messenger protocol
(`spec_v0.1.md`, to which this API corresponds).

- The API adds no cryptography: every server check below enforces a rule of that protocol.
- "spec N" and "protocol N" both refer to section N of `spec_v0.1.md`.

## Abbreviations

| Term         | Meaning                                                                |
|--------------|------------------------------------------------------------------------|
| CA           | Certificate authority; signs invitations, certificates and CRLs        |
| CMC          | Certificate Management over CMS; the enrolment messages (protocol 5.3) |
| CRL          | Certificate revocation list issued by the CA                           |
| DER          | Distinguished Encoding Rules of ASN.1                                  |
| SKI          | Subject key identifier                                                 |
| TTL          | Message lifetime, 24 h                                                 |
| `T_dup`      | TTL plus the clock skew: how long a `messageId` stays taken            |
| `T_idle`     | 15 min: a session unused for longer ends                               |
| `T_inactive` | 90 days: a user who has not authenticated for longer is disabled       |
| `T_session`  | Session token lifetime, 12 h by default                                |

## Transport rules

Other documents cite these rules by number.

1. **TLS.**
    - TLS 1.3 only (RFC 9846).
    - The client accepts only the server end-entity certificate it pinned in advance (ECDSA P-384), and sends nothing
      on a connection that fails the pin.
    - No 0-RTT: the server accepts no early data and the client sends none.

2. **HTTP.**
    - HTTP/2 (ALPN `h2`) or HTTP/1.1 (ALPN `http/1.1`).
    - Responses are never compressed, cached or redirected:
        - the server sends `Cache-Control: no-store`;
        - it sets no cookies;
        - it answers no request with a redirect.

3. **Paths.** Every operation is a fixed path under `/v1`, listed under [API](#api).

4. **Bodies.**
    - A DER body is `application/x-der` and holds exactly one DER value of the `MailApi` request type named under its
      operation, with no trailing bytes.
    - Parsing is strict DER. Rejected: indefinite lengths, non-minimal lengths, encoded `DEFAULT` values.
    - A blob body is `application/octet-stream` and holds the ciphertext bytes.

5. **Session token.**
    - Operations called with a session token (as stated under each) carry `Authorization: Bearer <t>`, where `<t>` is
      `base64url(DER(SessionToken))` (RFC 4648 §5, no padding, no line breaks).
    - The token comes from *Submit auth response*. It works over any TLS connection to the pinned server. The client
      keeps it in memory only.
    - On every operation with a session, before reading the body, the server verifies:
        - `mac` under `K_session`, with a constant-time comparison;
        - `context` = `"MAIL-SESSION-v1"`;
        - `expiresAt` > now;
        - the session has not ended by *Logout*, by inactivity longer than `T_idle`, or by revocation (spec 5.5.1);
        - `userId` is still listed in the directory. Otherwise the answer is `403 senderRevoked`, or `403 userInactive`
          when only inactivity keeps the user out.
    - A user is *listed* while all of these hold (spec 4.6):
        - no CRL has removed them;
        - both certificates are within their validity;
        - they authenticated, or their pair was listed, within `T_inactive`.
    - Lookups, recipients and sessions see listed users only.
    - The server ends a session unused for longer than `T_idle` and answers `401 sessionInvalid`.

6. **Operations without a session.**
    - The CA operations carry content signed by the CA key. The server verifies it against `CA_root`, held from
      configuration. The CA operations are:
        - *CA register invitation*;
        - *CA answer certification requests*;
        - *CA answer decrypted challenge*;
        - *CA upload certificates*;
        - *CA upload CRL*.
    - *Fetch enrolments* needs only enrolment IDs. Each is derived from a one-time code that only the CA and the
      invited user know and that never reaches the server, so only they can name it.
    - *Submit certification requests* and *Submit decrypted challenge* are accepted only for a registered, unexpired
      invitation, each in its turn. The identity proof inside is under the code, so the server does not check it.

7. **Errors.**
    - Status codes are 200, 400, 401, 403, 404, 409 and 503 only. Success is always 200.
    - Every other status carries a DER `ApiError` body (`application/x-der`).
    - Each `ApiErrorReason` maps to one status, given in the module.
    - What the client does:
        - on 401, it authenticates again with a new challenge; after `sessionInvalid`, only once the user enters the PIN
          (spec 5.5.3);
        - on 403, it stops and shows the reason;
        - on 503, it retries later with backoff.
    - Every server fault, overload or unreachable store is `503 unknownStatus` and reveals nothing more.

8. **Time.**
    - Every time value is `GeneralizedTime` in UTC, `YYYYMMDDHHMMSSZ`.
    - The `serverTime` of *Submit auth response* gives the client its clock offset.
    - The client refuses an offset of more than 1 h (spec 5.1.1) and does not use that session.

9. **Limits.** Fixed for API v1 and the same on every server:
    - DER body of *Submit message*: at most 1 MiB;
    - DER body of *CA upload CRL*: at most 4 MiB, since the CRL is complete with every revocation so far;
    - DER body of *CA register invitation* and of the four operations that store a CMC message: at most 8 KiB, so that
      one *Fetch enrolments* answer stays within a few MiB;
    - every other DER request body: at most 64 KiB;
    - blob: at most 64 MiB;
    - `OuterHeader.recipients`: at most 64 entries, and so at most 64 `UserID`s per *Lookup certificates*;
    - `OuterHeader.blobIds`: at most 32 entries;
    - *List new messages*: at most 100 entries per response;
    - *Fetch enrolments*: at most 100 enrolment IDs per request.

10. **Quotas.**
    - Storage: each user keeps at most 1 GiB stored at once.
        - It counts the bodies of the messages they submitted and the blobs they uploaded, each until its message's TTL
          ends.
        - A *Submit message* or *Upload blob* beyond it is `403 quotaExceeded`.
    - Rate: operations without a session are limited to 60 per minute per client IP address; beyond that the answer is
      `503 unknownStatus`. These are *Get challenge*, *Submit auth response*, the enrolment operations and the CA
      operations.

## MailApi module

- The module is self-contained.
- The protocol structures it carries are repeated here exactly as the protocol defines them: `UserID`, `MessageID`,
  `BlobID`, `OuterEnvelope`, `SessionToken`, and the invitation of protocol 5.3.2.
- `Certificate` and `CertificateList` are those of RFC 5280.
- The CMC messages of protocol 5.3 are carried as CMS `ContentInfo` values and are not repeated. The server checks only
  their outer form and, for the CA's responses, the CA signature.
- *Upload blob* has no DER request, because its body is the blob. *Fetch blob* has no DER response for the same reason.
- It is one ASN.1 module: the blocks in this section plus the request and response blocks under each operation in
  [API](#api). `END` closes it after the errors block.

`ApiErrorReason` reuses the outcome names of the protocol where the meaning is the same. ASN.1 identifiers start with
a lowercase letter and cannot contain `_`, which gives the camel case:

| Protocol outcome | `ApiErrorReason` |
|------------------|------------------|
| REJECTED         | `rejected`       |
| INVALID          | `invalid`        |
| SENDER_REVOKED   | `senderRevoked`  |
| DUPLICATE        | `duplicate`      |
| UNKNOWN_STATUS   | `unknownStatus`  |

#### Module header

```asn1
MailApi DEFINITIONS IMPLICIT TAGS ::=
BEGIN

IMPORTS
  Certificate, CertificateList
    FROM PKIX1Explicit88 { iso(1) identified-organization(3) dod(6)
      internet(1) security(5) mechanisms(5) pkix(7) id-mod(0)
      id-pkix1-explicit(18) };
```

#### Protocol structures carried by the API

```asn1
UserID    ::= OCTET STRING (SIZE (32))      -- Kupyna-256 of the DER SubjectPublicKeyInfo of Cert_sig
MessageID ::= OCTET STRING (SIZE (16))      -- random, chosen by the sender
BlobID    ::= OCTET STRING (SIZE (16))      -- random, chosen by the sender

OuterEnvelope ::= SEQUENCE {
  header        OuterHeader,
  content       ContentInfo }               -- id-envelopedData; the server does not parse it

OuterHeader ::= SEQUENCE {
  version       INTEGER (1),
  suiteId       INTEGER (1),
  messageId     MessageID,
  recipients    SEQUENCE SIZE (1..MAX) OF UserID,   -- sender included
  blobIds       SEQUENCE OF BlobID }                 -- attachments, in index order

ContentInfo ::= SEQUENCE {
  contentType   OBJECT IDENTIFIER,
  content       [0] EXPLICIT ANY DEFINED BY contentType }

SessionToken ::= SEQUENCE {
  body          SessionTokenBody,
  mac           OCTET STRING (SIZE (32)) }  -- Kupyna-256-KMAC(K_session, DER(body))

SessionTokenBody ::= SEQUENCE {
  context       UTF8String,                 -- "MAIL-SESSION-v1"
  userId        UserID,
  issuedAt      GeneralizedTime,
  expiresAt     GeneralizedTime,            -- issuedAt + T_session
  nonce         OCTET STRING (SIZE (16)) }

UserCertificates ::= SEQUENCE {
  certSig       Certificate,                -- Cert_sig
  certEnc       Certificate }               -- Cert_enc
```

#### Enrolment structures (protocol 5.3)

```asn1
EnrolmentID ::= OCTET STRING (SIZE (16))    -- first 16 bytes of Kupyna-256("MAIL-ENROL-ID-v1" ‖ code)

Invite ::= SEQUENCE {
  body          InviteBody,
  signature     OCTET STRING (SIZE (64)) }  -- CA key, DSTU 4145 over Kupyna-256(DER(body)), r ‖ s little-endian

InviteBody ::= SEQUENCE {
  context       UTF8String,                 -- "MAIL-INVITE-v1"
  enrolmentId   EnrolmentID,                -- derived from the one-time code
  displayName   UTF8String,                 -- the CN of the certificates to be issued
  validityDays  INTEGER (1..4294967295),    -- validity of both certificates, in days from issuance
  expiresAt     GeneralizedTime }           -- at most T_invite (7 days) after signing

CmcMessage ::= ContentInfo

EnrolmentMessage ::= SEQUENCE {             -- the body of the four operations that store a CMC message
  enrolmentId   EnrolmentID,
  message       CmcMessage }

EnrolmentAck ::= SEQUENCE {
  enrolmentId   EnrolmentID }
```

#### Errors

```asn1
-- Every non-200 response
ApiError ::= SEQUENCE {
  reason        ApiErrorReason,
  userIds       SEQUENCE OF UserID,        -- recipientUnknown: those recipients; else empty
  blobIds       SEQUENCE OF BlobID }       -- blobUnknown: that blob; else empty

ApiErrorReason ::= ENUMERATED {
  rejected             (1),   -- 400  malformed request: transport rules, DER, version, field rules
  invalid              (2),   -- 400  certificate, CRL or CA-signed structure fails profile, signature or time
  sessionInvalid       (3),   -- 401  session token missing, malformed, wrong mac or context, expired or ended
  challengeInvalid     (4),   -- 401  nonce not issued, already used, or older than 60 s
  authenticationFailed (5),   -- 401  Cert_sig fails validation or AuthTBS signature invalid
  senderRevoked        (6),   -- 403  caller's Cert_sig is not in the directory
  notRecipient         (7),   -- 403  caller is not in OuterHeader.recipients
  notFound             (8),   -- 404  no such path, message, blob or invitation, or the invitation expired
  recipientUnknown     (9),   -- 404  a recipient is not in the directory; see userIds
  blobUnknown          (10),  -- 404  blobId is not declared by an unexpired message of the caller; see blobIds
  duplicate            (11),  -- 409  messageId, blobId, UserID or enrolmentId taken, or enrolment message out of turn
  certificateRevoked   (12),  -- 409  certificate or UserID was removed by a CRL
  staleCrl             (13),  -- 409  cRLNumber not greater than the last applied
  unknownStatus        (14),  -- 503  server cannot answer now; retry later
  quotaExceeded        (15),  -- 403  the caller's stored messages and blobs would exceed the quota (rule 10)
  authCooldown         (16),  -- 403  the UserID is in cooldown after repeated failed authentications (spec 5.5.2)
  userInactive         (17) } -- 403  the user is disabled after T_inactive without authentication (spec 4.6)

END
```

## API

Every operation is `POST` with a DER body unless stated otherwise. The response on success is 200 with the named
response type. Failures are listed per operation as status and `ApiErrorReason`; they are evaluated in the order
given, after transport rules 3 to 7, and the first failure is the answer. Blobs belong to the message that declares
them: the message is submitted first, each declared blob is uploaded afterwards, and all of them are deleted with the
message at the TTL. A message is listed to its recipients only once every declared blob has been uploaded.

### Get challenge `POST /v1/auth/challenge`

Starts an authentication: the server issues a fresh challenge for the user.

**Caller:** any user can call it with no session token required.

```asn1
GetChallengeRequest ::= SEQUENCE {
  userId        UserID }

GetChallengeResponse ::= SEQUENCE {
  serverId      UTF8String,                -- the server's DNS name; AuthTBS.serverId
  nonce         OCTET STRING (SIZE (32)),  -- AuthTBS.nonce
  issuedAt      GeneralizedTime }          -- AuthTBS.issuedAt
```

**Failures:**

1. `403 authCooldown`: `userId` is in cooldown after failed authentications (spec 5.5.2).
2. For a user the directory does not list:
    - `403 senderRevoked`: `Cert_sig` of `userId` is not in the directory, or is revoked or expired;
    - `403 userInactive`: the user is otherwise listed but disabled for inactivity (spec 4.6).

### Submit auth response `POST /v1/auth/response`

Completes the authentication with the token's signature and returns the session token.

**Caller:** the user that got the challenge, with no session token, on the same TLS connection, because `AuthTBS`
carries the exporter value of that connection.

```asn1
AuthenticateRequest ::= SEQUENCE {
  nonce         OCTET STRING (SIZE (32)),  -- from GetChallengeResponse
  signature     OCTET STRING (SIZE (64)) } -- DSTU 4145 signature over Kupyna-256(DER(AuthTBS)), r ‖ s little-endian

AuthenticateResponse ::= SEQUENCE {
  sessionToken  SessionToken,
  serverTime    GeneralizedTime }
```

**Failures:**

1. `401 challengeInvalid`: the nonce was not issued by this server, was already used, or `now − issuedAt > 60 s`.
2. `403 authCooldown`: the stored `userId` is in cooldown (spec 5.5.2).
3. For a user the directory does not list:
    - `403 senderRevoked`: `Cert_sig` of the stored `userId` is no longer in the directory;
    - `403 userInactive`: the user is disabled for inactivity (spec 4.6).
4. `401 authenticationFailed`, when either:
    - `Cert_sig` fails the certificate profile or path validation to `CA_root`;
    - the signature does not verify over `AuthTBS` rebuilt from `"MAIL-AUTH-v1"`, the server's `serverId`, the stored
      `nonce`, `issuedAt`, `userId` and the exporter value of this connection.

**Effects:**

- The nonce is used up whatever the outcome.
- Every `authenticationFailed` counts toward the cooldown of the stored `userId` (spec 5.5.2).
- A successful authentication:
    - resets that count (spec 5.5.2);
    - is the user's last authentication (spec 4.6).

### Logout `POST /v1/auth/logout`

Ends the session of the token it carries (spec 5.5.1).

**Caller:** the user, with a session token, when they close the identity or the app, or the app locks (spec 5.5.3).

```asn1
LogoutRequest ::= NULL                     -- the session is the one of the token

LogoutResponse ::= SEQUENCE {
  endedAt       GeneralizedTime }
```

**Failures:** none beyond the transport rules.

**Note:** if the client never ends a session, the server ends it itself once it is unused for longer than `T_idle`, or
at `expiresAt`.

### Lookup certificates `POST /v1/certificates/lookup`

Returns the certificate pair of each requested user, for encrypting to them.

**Caller:** the user, with a session token.

```asn1
LookupCertificatesRequest ::= SEQUENCE {
  userIds       SEQUENCE SIZE (1..64) OF UserID }

LookupCertificatesResponse ::= SEQUENCE {
  found         SEQUENCE OF UserCertificates }  -- unlisted UserIDs are absent
```

**Failures:**

1. `400 rejected`: `userIds` has a repeated value.

### Submit message `POST /v1/messages`

Stores a message and places it in the mailbox of every recipient.

**Caller:** the user, with a session token: the sender, who must be among the recipients.

```asn1
SubmitMessageRequest ::= OuterEnvelope

SubmitMessageResponse ::= SEQUENCE {
  messageId     MessageID,
  submittedAt   GeneralizedTime }          -- deleted at submittedAt + TTL
```

**Failures:**

1. `400 rejected`, when any of:
    - `header.version` or `header.suiteId` is not 1;
    - `content.contentType` is not `id-envelopedData`;
    - `content.content` is not one well-formed `EnvelopedData`;
    - `recipients` (at most 64) or `blobIds` (at most 32) has a repeated value.
2. `409 duplicate`: `messageId` was accepted within `T_dup` by another submitter or with a different body. It is logged
   as a security event when the submitter differs.
3. `403 notRecipient`: the caller is not in `recipients`.
4. `404 recipientUnknown`: a recipient has no `Cert_sig` and `Cert_enc` in the directory. Every such recipient is in
   `userIds`.
5. `400 rejected`: once every recipient is listed, `recipientEncryptedKeys` does not match `recipients`
   (protocol 5.7).
6. `403 quotaExceeded`: the body would take the caller past the quota (transport rule 10).

**On success**, in one transaction, the server:

- stores the body as received;
- records every `blobId` of `header.blobIds` as awaiting upload;
- adds the message to the mailbox of every recipient;
- keeps `messageId` until `submittedAt + T_dup`.

**Visibility:**

- The message becomes visible, and takes the next cursor value:
    - at once, when `blobIds` is empty;
    - otherwise, when its last blob is uploaded.
- Cursors thus follow the order in which messages become visible, and a recipient's cursor never passes a message that
  is not visible yet.

### Upload blob `PUT /v1/blobs/{blobId}`

Uploads one attachment of an already submitted message. The body is `application/octet-stream`.

**Caller:** the user, with a session token: the submitter of the message that declares the blob.

```asn1
UploadBlobResponse ::= SEQUENCE {
  blobId        BlobID,
  size          INTEGER (0..MAX) }         -- bytes stored
```

**Failures:**

1. `400 rejected`: `{blobId}` is malformed or the body exceeds 64 MiB.
2. `404 blobUnknown`: the id is not declared in `header.blobIds` of an unexpired message submitted by the caller. The
   id is in `blobIds`.
3. `409 duplicate`: the blob was already uploaded with different bytes.
4. `403 quotaExceeded`: the blob would take the caller past the quota (transport rule 10).

**On success:**

- The bytes are stored under the message and deleted with it at the TTL.
- When this was the last awaited blob, the message becomes visible to its recipients and takes the next cursor value.

### List new messages `POST /v1/messages/list`

Returns the mailbox entries added after a cursor.

**Caller:** the user, with a session token.

```asn1
ListMessagesRequest ::= SEQUENCE {
  cursor        MailboxCursor }

ListMessagesResponse ::= SEQUENCE {
  messages      SEQUENCE SIZE (0..100) OF MailboxEntry,  -- ascending order
  cursor        MailboxCursor,             -- send in the next request
  more          BOOLEAN }                  -- TRUE: more entries follow cursor

MailboxEntry ::= SEQUENCE {
  messageId     MessageID,
  submittedAt   GeneralizedTime }

MailboxCursor ::= INTEGER (0..MAX)         -- 0: from the oldest stored message
```

**Failures:** none beyond the transport rules.

### Fetch message `POST /v1/messages/fetch`

Returns one message for verification and decryption.

**Caller:** the user, with a session token: a recipient of the message.

```asn1
FetchMessageRequest ::= SEQUENCE {
  messageId     MessageID }

FetchMessageResponse ::= OuterEnvelope     -- the bytes as submitted
```

**Failures:**

1. `404 notFound`, the same answer in all these cases:
    - the message does not exist;
    - it is not visible;
    - it has expired;
    - the caller is not in its `recipients`.

### Fetch blob `POST /v1/blobs/fetch`

Returns one attachment. The response is `application/octet-stream`.

**Caller:** the user, with a session token: a recipient of the message that declares the blob.

```asn1
FetchBlobRequest ::= SEQUENCE {
  blobId        BlobID }
```

**Failures:**

1. `404 notFound`: the blob has not been uploaded, or is not declared by an unexpired, visible message whose
   `recipients` contain the caller.

### CA register invitation `POST /v1/invites`

Registers an invitation the CA has signed (protocol 5.3.2), so that the server accepts one enrolment for it.

**Caller:** the CA, with no session token, before it gives the person the one-time code.

```asn1
RegisterInviteRequest ::= Invite

RegisterInviteResponse ::= SEQUENCE {
  enrolmentId   EnrolmentID }
```

**Failures:**

1. `400 invalid`, when any of:
    - `context` is not `"MAIL-INVITE-v1"`;
    - the signature does not verify with `CA_root`;
    - `expiresAt` is not after now, or is more than 7 days and 5 minutes (the clock skew tolerance) ahead;
    - `displayName` is empty;
    - `validityDays` is 0. A value outside 0 to 2^32 − 1 is not DER of the type: `400 rejected`.
2. `409 duplicate`: `enrolmentId` is registered with a different invitation.

**On success:**

- The invitation is stored with the time of registration.
- The same invitation registered again is answered 200.

### Submit certification requests `POST /v1/enrolment/request`

Hands the user's `PKIData` with the certification requests (protocol 5.3.4) to the CA.

**Caller:** the user's app, with no session token.

```asn1
SubmitCertificationRequestsRequest ::= EnrolmentMessage    -- message: the PKIData of protocol 5.3.4

SubmitCertificationRequestsResponse ::= EnrolmentAck
```

**Failures:**

1. `400 rejected`, when either:
    - `message` is not a `SignedData` with `eContentType` `id-cct-PKIData` whose controls start with `transactionId`
      and `senderNonce` (so the CA can always answer it);
    - its `reqSequence` does not hold a `tcr` with body part 10 and a `crm` with `certReqId` 11, each with a public key
      of the certificate profile (protocol 4.2).
2. `404 notFound`: no invitation is registered with `enrolmentId`, or its `expiresAt` has passed.
3. `409 duplicate`, when either:
    - a different `PKIData` is already stored for it;
    - another enrolment already requested the same `PK_sig` (the same `UserID`).

**On success:**

- The `PKIData` is stored as received, with the `UserID` of its `PK_sig` and the SKIs of both public keys (protocol 4.3,
  4.4), for reading.
- The server checks neither the identity proof nor the signatures inside; the CA does.
- The same `PKIData` submitted again is answered 200.

### Submit decrypted challenge `POST /v1/enrolment/pop`

Hands the user's `PKIData` with the decrypted challenge (protocol 5.3.6) to the CA.

**Caller:** the user's app, with no session token, after it has read the CA's challenge with *Fetch enrolments*.

```asn1
SubmitDecryptedChallengeRequest ::= EnrolmentMessage    -- message: the PKIData of protocol 5.3.6

SubmitDecryptedChallengeResponse ::= EnrolmentAck
```

**Failures:**

1. `400 rejected`: `message` is not a `SignedData` with `eContentType` `id-cct-PKIData` whose controls start with
   `transactionId` and `senderNonce`.
2. `404 notFound`: no invitation is registered with `enrolmentId`, or its `expiresAt` has passed.
3. `409 duplicate`, when either:
    - the CA has not answered the certification requests yet;
    - a different `PKIData` is already stored as the decrypted challenge.

**On success:**

- The `PKIData` is stored as received.
- The server does not open the CA's answer, so after a rejection the `PKIData` is stored too, and the CA leaves it
  unanswered.
- The same `PKIData` submitted again is answered 200.

### Fetch enrolments `POST /v1/enrolment/fetch`

Returns the named enrolments: the invitation and the CMC messages exchanged so far (protocol 5.3).

**Caller:** with no session token, either:

- the user's app, for its own enrolment;
- the CA, for the enrolment of every code it holds.

Each derives the IDs from the codes.

```asn1
FetchEnrolmentsRequest ::= SEQUENCE {
  enrolmentIds  SEQUENCE SIZE (1..100) OF EnrolmentID }

FetchEnrolmentsResponse ::= SEQUENCE {
  found         SEQUENCE OF Enrolment }    -- in request order; unregistered IDs are absent

Enrolment ::= SEQUENCE {
  invite        Invite,                    -- the bytes as registered
  messages      SEQUENCE SIZE (0..4) OF CmcMessage }
    -- as far as they exist, in this order, the bytes as stored: the PKIData with the certification requests,
    -- the PKIResponse with the challenge, the PKIData with the decrypted challenge, the PKIResponse with the
    -- certificates
```

**Failures:**

1. `400 rejected`: `enrolmentIds` has a repeated value.

**Notes:**

- An enrolment is returned after its invitation has expired too, so the user's app can recognize it. Nothing more is
  accepted for that enrolment (protocol 5.3.2).
- Whose turn it is:
    - after the user's `PKIData`, the CA's `PKIResponse` is awaited;
    - after the CA's challenge, the user's `PKIData`.
- A refusal or the certificates end the enrolment. A `PKIData` stored after a refusal is never answered.

### CA answer certification requests `POST /v1/enrolment/challenge`

Stores the CA's `PKIResponse` to the certification requests: the challenge or a rejection (protocol 5.3.5).

**Caller:** the CA, with no session token.

```asn1
AnswerCertificationRequestsRequest ::= EnrolmentMessage    -- message: the PKIResponse of protocol 5.3.5

AnswerCertificationRequestsResponse ::= EnrolmentAck
```

**Failures:**

1. `400 invalid`: `message` is not a `SignedData` with `eContentType` `id-cct-PKIResponse` whose signature verifies
   with `CA_root`.
2. `404 notFound`: no invitation is registered with `enrolmentId`, or its `expiresAt` has passed.
3. `409 duplicate`, when either:
    - no certification requests are stored for it;
    - a different `PKIResponse` already answers them.

**On success:**

- The `PKIResponse` is stored as received.
- The server does not open the controls inside.
- The same `PKIResponse` posted again is answered 200.

### CA answer decrypted challenge `POST /v1/enrolment/result`

Stores the CA's `PKIResponse` to the decrypted challenge: the certificates or a rejection (protocol 5.3.7).

**Caller:** the CA, with no session token, after it has listed an issued pair with *CA upload certificates*.

```asn1
AnswerDecryptedChallengeRequest ::= EnrolmentMessage    -- message: the PKIResponse of protocol 5.3.7

AnswerDecryptedChallengeResponse ::= EnrolmentAck
```

**Failures:**

1. `400 invalid`: `message` is not a `SignedData` with `eContentType` `id-cct-PKIResponse` whose signature verifies
   with `CA_root`.
2. `404 notFound`: no invitation is registered with `enrolmentId`, or its `expiresAt` has passed.
3. `409 duplicate`, when either:
    - no decrypted challenge is stored for it;
    - a different `PKIResponse` already answers it.

**On success:**

- The `PKIResponse` is stored as received.
- The server does not open the controls or the certificates inside.
- The same `PKIResponse` posted again is answered 200.

### CA upload certificates `POST /v1/certificates`

Lists a newly enrolled user in the directory (protocol 5.3.7).

**Caller:** the CA, with no session token, after it has issued the pair and before it posts it with *CA answer
decrypted challenge*. The CA signatures on the certificates authenticate the content, so the upload may come from any
host.

```asn1
UploadCertificatesRequest ::= UserCertificates

UploadCertificatesResponse ::= SEQUENCE {
  userId        UserID }                   -- the listed UserID
```

**Failures:**

1. `400 invalid`, when any of:
    - either certificate fails the certificate profile, including keyUsage `digitalSignature` and `keyAgreement` and
      the SKI;
    - either certificate is not signed by `CA_root`;
    - now is outside the validity of either certificate or of `CA_root`;
    - the subject `UID` of both does not equal `Kupyna-256(DER(certSig.subjectPublicKeyInfo))`;
    - the two subjects differ.
2. `409 certificateRevoked`: a serial number is in the last applied CRL, or a CRL has removed this `UserID`.
3. `409 duplicate`: the `UserID` is listed with a different pair.

**On success:**

- The pair is listed under the `UserID`, with the display name from the subject `CN`.
- The same pair uploaded again is answered 200.

### CA upload CRL `POST /v1/crl`

Applies a revocation list.

**Caller:** the CA, with no session token. The CA signature on the CRL authenticates the content.

```asn1
UploadCrlRequest ::= CertificateList

UploadCrlResponse ::= SEQUENCE {
  crlNumber     INTEGER (0..MAX),          -- the applied cRLNumber
  removed       SEQUENCE OF UserID }       -- users removed by this CRL
```

**Failures:**

1. `400 invalid`, when either:
    - the CRL is not v2 with `Dstu4145WithDstu7564(256)pb`, `issuer` equal to the subject of `CA_root`, and the
      extensions `cRLNumber` and `authorityKeyIdentifier`;
    - its signature does not verify with `CA_root`.
2. `409 staleCrl`: `cRLNumber` is not greater than the last applied one.

**On success**, in one transaction, the server:

- removes both certificates of every `UserID` that has a certificate serial in `revokedCertificates`;
- records those `UserID`s as removed for good;
- stores the CRL as the last applied.

From then on, for those users:

- their session tokens fail the session check;
- their challenges fail;
- they are refused as recipients.

Stored messages stay until they expire.
