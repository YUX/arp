# Security policy

Report suspected vulnerabilities privately to **offgrid@outlook.fr**.
Include the affected commit or version, operating system, expected behavior,
observed impact and a minimal reproduction using disposable identities.
Please keep sensitive details out of public issues and pull requests.

Never attach a live endpoint home, database, private key, pairing invite,
bearer token, callback URL or unredacted message log. The project aims to
acknowledge reports within 48 hours and address critical issues within seven
days.

## Scope

The current workspace covers the endpoint (`arp`), relay (`arp-relay`),
shared transport and cryptography, and the supplied deployment and demo
scripts. For the previous WebSocket implementation, identify the affected
`arpc` or `arps` version explicitly.

## Before testing

- Use disposable endpoints on a private network. Restrict relay enrollment
  and callback access. Follow the [deployment guide](deploy/README.md).
- Protect the entire endpoint home. Keep a single current copy of each
  identity and ratchet state. A stale backup can reuse message keys.
- Verify contact fingerprints independently. Possession of an invitation
  allows an attempt to pair. Treat incoming data as untrusted even after
  successful decryption.
- Review the [technical audit](docs/audit.md#remaining-operational-risks)
  before using real data. The custom protocol still needs independent review.
