# 1738. The SD-JWT verification result says when a credential passed with its status unavailable

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1732

## Context

[ADR-1732](1732-the-sd-jwt-verifier-checks-a-credentials-status-through-a-status-resolver-its-parameters-carry-and-a-list-it-cant-fetch-fails-closed-unless-they-accept-it.md)
decision 4 lets a caller set `AcceptUnavailableStatus`, so a credential whose status the resolver can't get passes
the status check, and its consequences note that the result then doesn't say the status went unchecked. A revoked or
suspended credential passes this way while its list is out of reach, and the host that accepted it can't tell it from
one whose status was read: it can neither log it nor limit what it may do.

## Decision

**`SdJwtVerificationResult.IsStatusUnavailable` is `true` when the verifier accepted a credential whose status the
resolver of its `SdJwtStatusCheck` couldn't get, under `AcceptUnavailableStatus`.**

1. **The flag.** `IsStatusUnavailable` is `true` only on a valid result whose status check took the outage path of
   ADR-1732 decision 4. It is `false` when the status was read and accepted, when the parameters carry no
   `StatusCheck`, and on a failed result.
2. **Who sets it.** Only the verifier sets it. The public `Success` factories create a result with it `false`; an
   internal overload takes it, so the public API gains the property alone.
3. **Experimental.** The property carries `NCJEXP0002`, the Token Status List's ID, as the status check does.

This amends ADR-1732, whose result said nothing of a status that went unchecked.

## Options considered

- **Log the outage in the verifier.** Rejected: the verifier logs nothing today, and a log line leaves the host's
  own code unable to limit what the credential may do.
- **A status outcome on the result, such as not checked, read or unavailable.** Rejected for now: the caller knows
  whether its parameters carried a `StatusCheck`, and a valid result under one has its status read unless this flag
  says otherwise.
- **A public `Success` overload that takes the flag.** Rejected: only the verifier knows the outage, and a test
  double that needs the flag can wrap the verifier.
- **A flag on the result that only the verifier sets (chosen).**

## Consequences

- A host that accepts an unavailable status reads `IsStatusUnavailable` and can log the credential, refuse it for a
  sensitive operation, or check it again once the list is back.
- Smell: `IsStatusUnavailable` `true` on a failed result, or on a result whose status the resolver read.

## References

- [ADR-1732](1732-the-sd-jwt-verifier-checks-a-credentials-status-through-a-status-resolver-its-parameters-carry-and-a-list-it-cant-fetch-fails-closed-unless-they-accept-it.md):
  The SD-JWT verifier checks a credential's status through a status resolver its parameters carry, and a list it
  can't fetch fails closed unless they accept it — amended here
- [#593](https://github.com/NCodeGroup/Jose/issues/593) (this decision)
