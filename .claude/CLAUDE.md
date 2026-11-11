# dstu-email

`dstu-email` is a centralized E-Mail system based on DSTU cryptography. It provides admins and users with ability to
authorize via DIAMOND 2000 token.

## Documentation is the source of truth

The specification and the API document in `docs/` describe and specify the architecture, API and system
design: entities, requirements, assumptions, used cryptographic protocols and flows.

- [`docs/spec_v0.1.md`](../docs/spec_v0.1.md): the protocol specification. Start here.
- [`docs/server-api.md`](../docs/server-api.md): the server API: transport rules, the `MailApi` ASN.1 module, every
  endpoint with its request, response, caller and failures.

The two documents are one pair: a change to a structure, constant, outcome name or rule in one is applied to the
other in the same change, and the report names both files.

Before implementing anything, the agent MUST:

1. Read the parts of `docs/spec_v0.1.md` and `docs/server-api.md` relevant to the change.
2. Check that the planned change complies with the specification: protocols, constants (`docs/spec_v0.1.md` 5.12),
   agreements, security assumptions, defined flows.
3. If the change is **not** compliant with the specification (or it is silent, ambiguous or contradictory on the
   point), stop and tell the operator before writing code: describe the conflict, quote or link the relevant section,
   and propose options (adjust the change, or update the specification). Do not silently diverge from the specification,
   and do not edit the specification to match an implementation without the operator's approval.
