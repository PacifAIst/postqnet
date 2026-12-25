<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Strategy

## Corporate Mindset: Advanced Security for Critical Industries

**State on 25 December 2026, version 0.2.1:** experimental, not audited. This page is for people who decide about security in defense, energy, critical infrastructure and other sectors where a breach costs far more than the software.

The mindset fits in one sentence: **a connection that cannot be protected does not open, and whoever runs the site gets the evidence.**

### Why `pqn://` fits these sectors

| What they worry about | What `pqn://` does | Where to check |
|---|---|---|
| Traffic recorded today and decrypted in ten years | Keys stay secret as long as either X25519 or ML-KEM-768 holds. An attacker has to break both | [Protocol, 6](PROTOCOL.md#6-key-exchange) |
| A connection that gets weaker without a word | It fails closed. There is no weaker mode in the program, and every failure ends in one of 33 codes | [Protocol, 12](PROTOCOL.md#12-codes) |
| Interception behind a certificate that the computer was made to trust | The key exchange notices before one byte of the page moves (E103). Visitor and operator both learn which certificate and which address were involved | [Threat model, case 1](THREAT-MODEL.md#1-something-on-the-way-ends-or-strips-the-outer-connection) |
| One stolen key that opens everything | New keys after 95 to 110 seconds, and old ones are erased after 150 at the latest. Stolen traffic keys open 120 seconds of traffic at most | [Protocol, 7](PROTOCOL.md#7-epochs) |
| One bad page that reaches the rest of the network | Each site is confined to its own address, in one tab, for a fixed time. The browser enforces that, and the extension enforces it again | [Protocol, 10.2](PROTOCOL.md#102-what-a-page-may-do) |

It is made for few and valuable web pages: control-room dashboards, maintenance portals, access for suppliers and remote sites. It is not a VPN for whole networks, it needs a current Chrome or Edge, and it does not help on a computer that is already taken over.

### What these buyers pay for

Not for the algorithms. Those are public standards with free libraries. They pay for three things:

1. **Auditability.** The source code, the protocol, the threat model, two machine-checked models and every single measurement are public. A buyer's own laboratory can check all of it without asking us, because the license allows evaluation and testing for any number of users.
2. **Evidence of interception.** Each E103 becomes one line in words and one in JSON in the server's log: the time, the address the connection came from, both certificates, the address the visitor was sent to, and the likely cause. A monitoring system can read it as it is. One report is a lead, because anyone can play a visitor. Many from different places are evidence.
3. **Compliance posture.** The EU wants high-risk uses, energy and other critical infrastructure among them, on post-quantum cryptography by the end of 2030 [1, 2]. NIS2 obliges operators to manage the risk that comes from each direct supplier [3]. `pqn://` gives them something concrete to put in their files: hybrid key exchange, a hard limit on key lifetime, and logged interceptions.

A posture is not a certificate. Until it is true, we do not say *audited*, *certified*, *approved for classified information* or *unbreakable*, and we do not borrow the names of the projects we build on.

### How the license tiers map to procurement

The [license](../LICENSE) defines who counts as a user and has the list prices.

| Users | Price per year | How it is bought |
|---|---|---|
| Up to 5 | Free | Not at all. A team can run a real pilot the same day |
| 6 to about 570 | Up to 15,000 EUR | As a small purchase. A public body in Spain, for example, can buy supplies and services below 15,000 EUR as a minor contract [4] |
| Up to 10,000 | Up to 133,320 EUR | By tender or framework contract. One year stays below the 140,000 EUR from which EU-wide rules apply to central government [5] |
| More than 10,000 | Written quote | Negotiated, together with a support agreement |

So small teams start without a purchase, and organizations that depend on it pay. The price per user falls from 4 EUR to 1 EUR a month. Comparable access products list 5 USD to 18 USD per user and month, support included [6, 7, 8], and the closest one, a self-hosted commercial license, costs 2,000 EUR a year for up to 50 users [9]; here, 50 users cost 1,920 EUR. `pqn://` asks for less because it comes without support, has no audit yet and carries web pages only.

### What must be true before these sectors adopt it

| It takes | Today | What closes the gap |
|---|---|---|
| **A specification** that others can build from | [PROTOCOL.md](PROTOCOL.md) is complete, but nobody outside has reviewed it, and it can still change | An outside review, then a frozen PQN/1 |
| **Test vectors** | Only for the two key encapsulation mechanisms | Vectors for every message, the key schedule and one rotation |
| **A second implementation** | None | An independent one that passes the vectors and talks to ours |
| **Validity on real networks** | Every measurement comes from one virtual machine with an emulated link | Measurements over real providers, mobile networks and company firewalls, on Windows PCs and a real server |
| **An audit** of the code and the design | None | An outside audit, published in full |
| **Somebody who answers** | The license includes no support and no updates, with or without payment | A signed support agreement with response times. For these buyers it is part of the product, not an extra |
| **EU product law** | Since 11 September 2026, makers of products with digital elements must report vulnerabilities under active attack; from 11 December 2027 the rest of the Cyber Resilience Act applies, security updates and conformity included [10]. Products with a VPN function are on its list of important ones [11] | A process for vulnerabilities and updates before the first paid license in the EU |
| **National approval** | For its national security systems, the United States accepts ML-KEM-1024 only, in validated modules [12]. The outer connection here uses ML-KEM-768, and our variant with ML-KEM-1024 is experimental | Out of reach for now, so European operators come first |

Until then, the honest offer is a pilot with up to 5 users, on a system where a failure hurts nobody.

### Sources

1. European Commission, [post-quantum cryptography](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)
2. ENISA, [the EU roadmap in detail](https://www.enisa.europa.eu/media/57522)
3. NIS2 Directive (EU) 2022/2555, [Article 21](https://advisera.com/nis2/cybersecurity-risk-management-measures/)
4. Congress of Deputies, [minor contracts](https://www.congreso.es/es/cem/contratmenor)
5. Government of Spain, [thresholds for public contracts, March 2026](https://administracion.gob.es/pag_Home/es/Tu-espacio-europeo/derechos-obligaciones/empresas/contratacion-publica/participar-licitaciones/umbrales-regimen-juridico)
6. NetBird, [pricing](https://netbird.io/pricing): 6 and 12 EUR per user and month
7. Insighttoolz, [ZTNA for small teams, November 2026](https://insighttoolz.com/vpn/best-ztna-solutions/): Twingate from 5 USD, Cloudflare Zero Trust 7 USD
8. Everpod, [Tailscale pricing, November 2026](https://everpod.ai/guides/tailscale-pricing): 8 and 18 USD
9. WZ-IT, [NetBird and Cloudflare compared, December 2026](https://wz-it.com/en/blog/netbird-vs-cloudflare-zero-trust-comparison/)
10. European Commission, [Cyber Resilience Act, 11 September 2026](https://commission.europa.eu/news-and-media/news/safer-and-more-secure-digital-products-2026-09-11_en)
11. Regulation (EU) 2024/2847, [Annex III, class I](https://www.cyberresilienceact.eu/annexes.html)
12. NSA, [CNSA 2.0 questions and answers](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)
