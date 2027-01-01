# GoBGP: BGP implementation in Go

[![Go Report Card](https://goreportcard.com/badge/github.com/osrg/gobgp)](https://goreportcard.com/report/github.com/osrg/gobgp)
[![Tests](https://github.com/osrg/gobgp/actions/workflows/ci.yml/badge.svg)](https://github.com/osrg/gobgp/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/osrg/gobgp/v4.svg)](https://pkg.go.dev/github.com/osrg/gobgp/v4)
[![Releases](https://img.shields.io/github/release/osrg/gobgp/all.svg?style=flat-square)](https://github.com/osrg/gobgp/releases)
[![LICENSE](https://img.shields.io/github/license/osrg/gobgp.svg?style=flat-square)](https://github.com/osrg/gobgp/blob/master/LICENSE)

GoBGP is an open source Border Gateway Protocol (BGP) implementation designed from scratch for
modern environment and implemented in a modern programming language,
[the Go Programming Language](http://golang.org/).

----

## Install

Try [a binary release](https://github.com/osrg/gobgp/releases/latest).

## Documentation

### Using GoBGP

- [Getting Started](docs/sources/getting-started.md)
- CLI
  - [Typical operation examples](docs/sources/cli-operations.md)
  - [Complete syntax](docs/sources/cli-command-syntax.md)
- [Route Server](docs/sources/route-server.md)
- [Route Reflector](docs/sources/route-reflector.md)
- [Policy](docs/sources/policy.md)
- Zebra Integration
  - [FIB manipulation](docs/sources/zebra.md)
  - [Equal Cost Multipath Routing](docs/sources/zebra-multipath.md)
- [MRT](docs/sources/mrt.md)
- [BMP](docs/sources/bmp.md)
- [EVPN](docs/sources/evpn.md)
- [Flowspec](docs/sources/flowspec.md)
- [RPKI](docs/sources/rpki.md)
- [Metrics](docs/sources/metrics.md)
- [Managing GoBGP with your favorite language with gRPC](docs/sources/grpc-client.md)
- Go Native BGP Library
  - [Basics](docs/sources/lib.md)
  - [BGP-LS](docs/sources/bgp-ls.md)
  - [SR Policy](docs/sources/lib-srpolicy.md)
- [Graceful Restart](docs/sources/graceful-restart.md)
- [Additional Paths](docs/sources/add-paths.md)
- [Peer Group](docs/sources/peer-group.md)
- [Dynamic Neighbor](docs/sources/dynamic-neighbor.md)
- [eBGP Multihop](docs/sources/ebgp-multihop.md)
- [TTL Security](docs/sources/ttl-security.md)
- [BFD](docs/sources/bfd.md)
- [Confederation](docs/sources/bgp-confederation.md)
- Data Center Networking
  - [Unnumbered BGP](docs/sources/unnumbered-bgp.md)
- [Sentry](docs/sources/sentry.md)

### Externals

- [Tutorial: Using GoBGP as an IXP connecting router](http://www.slideshare.net/shusugimoto1986/tutorial-using-gobgp-as-an-ixp-connecting-router)
- [GoBGP.nix: A NixOS module for GoBGP. Containing a working FRR implementation and a rich set of Options](https://github.com/wavelens/gobgp.nix)

## Community, discussion and support

We have the [Slack](https://join.slack.com/t/gobgp/shared_invite/zt-g9il5j8i-3gZwnXArK0O9Mnn4Yu~IrQ) for questions, discussion, suggestions, etc.

You have code or documentation for GoBGP? Awesome! Send a pull
request. No CLA, board members, governance, or other mess. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for info on
code contributing.

## Licensing

GoBGP is licensed under the Apache License, Version 2.0. See
[LICENSE](https://github.com/osrg/gobgp/blob/master/LICENSE) for the full
license text.

## Fork branch booty/v4.13

This branch is the upstream release v4.13.0 with the patches that
[BOOTy](https://github.com/telekom/BOOTy) needs and no upstream release has,
one commit per patch. Its tags are `v4.13.0-booty.N`. The tags
`v4.11.0-booty.N`, `v4.10.0-booty.N` and older ones stay as they are.

| Patch | Upstream |
| ----- | -------- |
| Enhanced Route Refresh (RFC 7313), with a bound on the stale routes of a BoRR without an EoRR | osrg/gobgp#3868, open |
| Paths-Limit capability (draft-abraitis-idr-addpath-paths-limit) | osrg/gobgp#3858, closed until the draft is a working group document or an RFC |
| `timers` option `connect-at-once`, off by default | osrg/gobgp#3902, open |
| The losing incoming connection of a collision is closed when its OPEN arrives | osrg/gobgp#3877, open |
| `ResetPeerRequest.bfd_down` (Cease/BFD Down for an application with its own BFD) | osrg/gobgp#3901, closed; part of the v5 redesign in osrg/gobgp#3909 |
| Idle hold backoff and reset in Idle like FRR 10 | osrg/gobgp#3875, open, covers a part |
| One connection is kept in every connection collision | not proposed |
| Graceful restart routes stay over an administrative shutdown | osrg/gobgp#3897, open issue |

Dropped with this base, because a release has them: the EVPN ARP/ND
extended community (osrg/gobgp#3857), BFD listeners per bind interface
(osrg/gobgp#3874), RD and RT range checks (osrg/gobgp#3878), a connection
with an idle hold time of 0 (osrg/gobgp#3880), no dial in OpenConfirm
(osrg/gobgp#3900) and no session end for an LLGR tuple with a stale time of
0 (osrg/gobgp#3899). The last one replaces the fork's own check of the
forwarding state bit in the OPEN of a new connection, which RFC 4724
Section 5 and FRR do not have.
