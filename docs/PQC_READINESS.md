# Post-quantum readiness (pqc_readiness)

One worker answers one question. Can this ECU's diagnostic path carry a post-
quantum signature of the required size over ISO-TP. It tests transport carrying
capacity, not cryptography.

## Why it matters

Today's diagnostic authentication uses ECDSA, about 64 bytes. A post-quantum
signature is far larger.

| Scheme | Signature bytes | Message fits classic ISO-TP (4095) |
| --- | ---: | --- |
| ECDSA P-256 | 64 | yes |
| ML-DSA-44 | 2420 | yes |
| ML-DSA-65 | 3309 | yes |
| ML-DSA-87 | 4627 | no, needs extended length |

Sizes from NIST FIPS 204. A car sold this year is serviced long after post-
quantum signatures are required. An ECU whose receive buffer or ISO-TP layer
cannot carry the size cannot move to post-quantum authentication without new
firmware.

## What it does

It sends a 0x29 Authentication payload at the classical size first, then at each
ML-DSA size. It records, per profile, the signature bytes, the full UDS message
bytes, the length format, the transport result and the response code.

Transport results are kept distinct:
- delivered, the ECU reassembled and answered.
- size_rejected, the receiver refused the size with a real flow-control overflow.
- blocked, the safety gate refused to send it.
- inconclusive, a timeout or ambiguous failure.
- local_limit, the sender could not send it.

A size finding is raised only when the classical baseline was delivered and a
larger size was explicitly refused. A timeout is never read as a size limit.

## Honest scope

It measures carrying capacity, not whether a signature verifies. Reports record
verification as not_assessed throughout. Application handling, such as the auth
service being unimplemented, is noted separately and never changes a transport
result.

## Safety

The 0x29 probing is read-oriented and runs on a confirmed bench. No writes,
resets or flashing. The transport gate still applies.

## Sim model

Two profile fields drive it, with secure (PQC-ready) defaults:
- `max_isotp_rx`: the largest message the ECU reassembles. None means no limit.
- `isotp_extended`: whether the receiver understands the 32-bit extended-length
  first frame.

A legacy ECU sets a small `max_isotp_rx` or turns extended off to plant the gap.

## Roadmap

Phase 1, this worker, is transport readiness over ISO-TP. Phase 2 is hybrid
secure-boot manifest capacity. Phase 3 is DoIP and cross-transport comparison.
Phase 4 is fleet-level reporting.
