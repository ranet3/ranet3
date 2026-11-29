---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Quick start"
description: "Two NixOS hosts joined into one mesh: keys, trust document, config and service."
created: 2026-11-29
updated: 2026-11-29
order: 25
---

This page joins 2 NixOS hosts into one mesh. Host A runs the node
`example/alpha` at `192.0.2.1`, and host B runs `example/bravo` at `192.0.2.2`.
Each dials and answers the other on UDP port 13000, holds an address of
`203.0.113.0/24` on its tun and announces it.
[Running it as a service](service.md) lists the module's options, and
[the configuration reference](configuration-reference.md) every key.

## Keys

Each host makes a key of its own and prints its public half as a JSON string:

```sh
sudo install -d -m 0700 /var/lib/ranet3
sudo openssl genpkey -algorithm ed25519 -out /var/lib/ranet3/key.pem
sudo chmod 0600 /var/lib/ranet3/key.pem
sudo openssl pkey -in /var/lib/ranet3/key.pem -pubout | jq -Rs .
```

A block of the trust document holds 1 key, and every node the block lists signs
with it, as [key files](trust.md#key-files) says. An organization may appear in
more than 1 block, each with its own key, as
[organization](trust.md#organization) says. The document below therefore gives
each host a block of its own under the organization `example`, and neither host
holds the other's private key. Listing both nodes in 1 block would instead mean
copying 1 private key to both hosts.

## Trust document

Both hosts read the same document. Write it once, with each block's `public_key`
the string its host printed, and copy it to `/var/lib/ranet3/trust.json` on
both:

```json
[
  {
    "organization": "example",
    "public_key": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----\n",
    "nodes": [
      {
        "common_name": "alpha",
        "endpoints": [
          {
            "serial_number": "0",
            "address_family": "ip4",
            "address": "192.0.2.1",
            "port": 13000
          }
        ],
        "remarks": {}
      }
    ]
  },
  {
    "organization": "example",
    "public_key": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----\n",
    "nodes": [
      {
        "common_name": "bravo",
        "endpoints": [
          {
            "serial_number": "0",
            "address_family": "ip4",
            "address": "192.0.2.2",
            "port": 13000
          }
        ],
        "remarks": {}
      }
    ]
  }
]
```

Each endpoint carries the address the other host dials, and a `port` equal to
the node's own `link.port`, which the daemon does not check, as
[endpoint](trust.md#endpoint) says.

## Config and service

Host A imports the module and writes its settings:

```nix
{
  imports = [ inputs.ranet3.nixosModules.ranet3 ];

  networking.ranet3 = {
    enable = true;
    openFirewall = true;
    settings = {
      node = "example/alpha";
      overlay = [ "203.0.113.0/24" ];
      auth = {
        key = "/var/lib/ranet3/key.pem";
        trust = "/var/lib/ranet3/trust.json";
      };
      link = {
        port = 13000;
        endpoints = [
          {
            serial = "0";
            family = "ip4";
          }
        ];
        listen = true;
      };
      dial.all = true;
      cap = {
        table.addresses = [ "203.0.113.1/32" ];
        route.announce = [ "203.0.113.1/32" ];
      };
    };
  };
}
```

Host B writes the same with `example/bravo` as `node` and `203.0.113.2/32` in
both lists.

- `inputs.ranet3` is `github:ranet3/ranet3` as an input of the host's own flake,
  which [the host's flake](service.md#the-hosts-flake) binds.
- `dial.all` dials every other node the trust document names, and `link.listen`
  answers the other host's dial, so each host dials and answers.
- `openFirewall` lets UDP 13000 in through `networking.firewall`.
- `cap.table.addresses` puts the node's address on its tun, and
  `cap.route.announce` announces it. Without the announcement the session still
  forms and carries nothing to that address, as
  [getting started](getting-started.md#running) gives.
- `overlay` names the prefix the mesh numbers its nodes from, as
  [configuration](configuration.md#structure) describes.

Each host's flake, as [the host's flake](service.md#the-hosts-flake) shows,
names its configuration after its node here, `alpha` on host A and `bravo` on
host B. Host A runs the first line to switch, and host B the second:

```sh
sudo nixos-rebuild switch --flake /etc/nixos#alpha
sudo nixos-rebuild switch --flake /etc/nixos#bravo
```

A daemon that starts before the key and the trust document are in place waits
for them, as [restarts and the network](service.md#restarts-and-the-network)
describes.

## Checking it

On either host:

```sh
sudo ranet3 sessions
sudo ranet3 routes
```

The first lists a session with the other node, and the second lists the other
node's address once its announcement arrives.
[Command line](cli.md#reading-state) lists the other views.

To carry the LANs behind the 2 hosts, follow
[a site behind each node](sites.md).
