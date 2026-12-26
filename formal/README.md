<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# Formal model

Two theories for the [Tamarin prover](https://tamarin-prover.com) cover the key exchange of [PROTOCOL.md](../docs/PROTOCOL.md), section 6, and the chain of epochs of section 7.

```sh
tamarin-prover --derivcheck-timeout=300 --prove formal/pqn1.spthy
tamarin-prover --derivcheck-timeout=300 --prove formal/pqn1-epochs.spthy
tamarin-prover --derivcheck-timeout=300 -D=EXECUTABLE --stop-on-trace=BFS --prove='runs_*' formal/pqn1-epochs.spthy
```

[TESTING.md](../docs/TESTING.md), part 3, says how to install Tamarin and Maude. Every lemma is proved without interaction, with Tamarin 1.10.0 and Maude 3.5 and also with Tamarin 1.12.0 and Maude 3.5.1: on one core of a 2.8 GHz Xeon, the first theory in about 14 minutes, the second in about 8. The third line checks, apart from the other lemmas, that the chain model can run (below). `--derivcheck-timeout=300` lets Tamarin finish its check that every message in the rules can be derived, which takes 10 to 20 seconds here; with the default limit of 5 seconds, it gives up and warns that a wellformedness check failed. The files are UTF-8: where the system's locale is not, start with `export LC_ALL=C.UTF-8`.

## One exchange in full: `pqn1.spthy`

The pqIK pattern over X-Wing, both TLS exporters sealed into it, the interception report in both directions (E103), and key confirmation by the first tunnel packet. The adversary controls the network, can reveal any long-term key at any time, and can break either half of X-Wing: one rule hands it every X25519 secret key that ever exists (a quantum computer, now or later), another every ML-KEM secret key (a flaw in ML-KEM).

| Lemma | What it says |
|---|---|
| `executable` | A client and a site can complete an exchange and agree. |
| `interception_is_reported` | A client whose outer connection something in between ended can get the sealed E103. |
| `interception_is_reported_both_ways` | The intercepted client gets the site's report, and the site gets the client's. |
| `site_report_is_authentic` | What the intercepted client learns about the site's side came from the site, unless the site's key was revealed or both halves of X-Wing were broken before. |
| `client_report_is_authentic` | What the site learns about the client's side came from that client: nobody in between can write a report in an honest client's name, unless that client's key was revealed or both halves were broken before. |
| `client_authentication` | A client that accepts shares session, exporter and key with the real site, and its outer connection reached that site, unless the site's key was revealed or both halves of X-Wing were broken before the end of the exchange. |
| `client_secrecy` | The client's key stays secret unless the site's key was revealed before the exchange ended, or both halves of X-Wing are broken at some time. The client's own key may be known. |
| `site_authentication` | A private site that commits to a listed client's key agrees with that client, unless the client's key was revealed or both halves were broken before. |
| `site_secrecy` | The key a private site commits to is secret, unless the client's key was revealed before, or both halves are broken at some time. |

Eight helper lemmas (`*_sources`) say where each secret can come from; the prover shows them first and then uses them. A `tactic` tells it in which order to look at open questions in some lemmas.

**A check of the check.** With the comparison of the exporters taken out of the site's rule, Tamarin finds a trace in 13 steps in which a party in between ends the client's connection and the client accepts anyway. With the comparison in place, it shows that no such trace exists.

## The chain: `pqn1-epochs.spthy`

The previous root mixed into each exchange, attempt numbers and retries with new ephemeral keys, the edge's candidate replaced only by a higher attempt and committed on the first packet under its keys, and the tunnel's replay window. X-Wing is one ideal KEM here; the first theory covers its halves. The adversary controls the network, delays, repeats and reorders messages across attempts, epochs and sessions, and can reveal at any time the site's key, a client's key, the ephemeral key of any attempt and the root of any epoch (a memory snapshot).

It models two consecutive epochs with two attempts each. The rules depend on the epoch number only through the root, and the first epoch's root is public, the worst case for an earlier epoch, so what holds for these two holds for any epochs n and n + 1. With unbounded counters the prover unrolls the retry loop and the chain without end.

| Lemma | What it says |
|---|---|
| `client_authentication` | A client that installs keys shares them with an edge of the real site, for the same session, epoch and attempt, unless the site's key was revealed before. |
| `edge_authentication` | An edge commits only keys that the client installed, for the same session, epoch and attempt, unless the client's key was revealed before. |
| `stolen_site_key_cannot_take_over` | A site key stolen during a session does not let the thief take over that session: once an epoch is set up with the real edge, the next can only be set up with the real edge, as long as that epoch's root and ephemeral key stay in memory. |
| `client_installs_each_epoch_once` | Whatever answers arrive, the client installs each epoch of a session once. |
| `same_key_at_both_ends` | Never two keys for one epoch: client and edge hold the same key, previous root and attempt for the same epoch number, unless the client's key was revealed. |
| `abandoned_attempts_never_commit` | A delayed or repeated PQ-INIT of an attempt that the client gave up never becomes the edge's key. |
| `keys_never_repeat` | No two commits, in any session or epoch, have the same key, so one replay window per key is enough. |
| `data_authentication` | A packet that the edge accepts under an epoch's key was sent by a client under that key, unless the committed client's key was revealed. |
| `epoch_secrecy` | An epoch's key is secret unless the site's key was revealed before the exchange ended, or the site's, the attempt's ephemeral and the client's keys were all revealed. |
| `chain_secrecy` | Post-compromise secrecy through the chain: the next epoch's key stays secret even if the site's, the client's and the next ephemeral key are revealed later, as long as this epoch was set up while the site's key was safe and its root and ephemeral key stay in memory. |
| `root_secrecy` | The same for the root that the next epoch builds on, which a memory snapshot also reveals. |
Six helper lemmas say where each secret can come from, and five tactics say in which order to look at open questions.

**Can the model run?** A lemma of the form "whenever X, then Y" holds trivially if X can never happen, so the third command adds restrictions that only remove traces (one site, one client, one edge session, each attempt answered once, an honest network that delivers messages as they were sent, nothing revealed) and searches breadth-first:

| Lemma | What Tamarin finds |
|---|---|
| `runs_client_installs` | A trace in which the client installs an epoch's keys. |
| `runs_edge_commits` | A trace in which the edge commits the first epoch on the client's confirmation. |
| `runs_second_epoch` | A trace in which the edge commits the second epoch, on the first epoch's root (retries left out). |

The three take about three minutes together. A search for a run in which a retry leads to a commit, or data flows under the second epoch, did not end within fifteen minutes and 16 GB; these are shown by the code (the simulation, the random walks and the browser and endurance tests), not by this model.

## What stays outside the proofs, and what covers it instead

| Outside | Covered by |
|---|---|
| Time: when to rotate (95 to 110 s), the 120 s and 150 s limits, the 30 s overlap, erasure, timeouts | The simulation of both state machines in `crates/pqn-epoch/tests/simulation.rs`: 1,000,000 sessions of up to ten minutes with delay, loss, reordering, duplication and blackouts, checked after every event; the real programs with the real timing (3,435 rotations in the [benchmarks](../benchmarks/README.md)) |
| The failure state machine: every code in every state | `crates/pqn-epoch/tests/fsm.rs`: random walks with every code, and results of attempts that never ran |
| The tunnel engine, BoringTun (Noise IKpsk2) | Used unmodified, with its own analyses. Only its replay window enters the model, as a restriction. Keyed by the epoch's psk, it can only add protection |
| More than two epochs and two attempts | The argument above, the simulation, and the code, whose rules do not depend on the epoch number except through the root |
| Padding, the inner streams, the second suite | Tests of `crates/pqn-tunnel` and `crates/pqn-proto` |
| Anything below the outer exporter | `pqn1.spthy` reduces TLS to its exporter; the carrier tests play interceptors against the real TLS stack |
| The browser: confinement, consent, first contact | The Chrome tests in `tests/e2e` |

**What the models simplify.** The protocol binds the transcript as associated data of every seal; the models mix the public parts of PQ-INIT, and in the second the client's static key, into the chaining key instead. Either way, a change on the way leaves the two ends with different keys. X-Wing's combiner hashes the two shared keys; the X25519 ciphertext and public key, which X-Wing also hashes, matter only for its computational proof. In the reports, an exporter stands for what each end saw (in the code: certificate hashes and addresses).
