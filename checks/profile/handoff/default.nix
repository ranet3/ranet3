# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# Two nodes on one link and a transit node each reaches over an uplink of its
# own, every one a machine with a kernel and a clock of its own and in an
# organization of its own. A fault at either end of the link moves the traffic
# between the two onto the transit node and back.
{
  inputs,
  jq,
  lib,
  nftables,
  openssl,
  pkgs,
  python3,
  ranet3,
  testers,
}:

let
  authority = "MCowBQYDK2VwAyEAxoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=";
  port = 4500;
  # each node's Babel Hello interval in seconds, which sets how long an end holds a neighbor that went silent
  hello = 1;

  # every node the trust document lists, with its overlay address, its links and the address it holds on each
  # node3 is a member that runs nowhere
  members = {
    node1 = {
      node = "org-a/node-1";
      overlay = "192.0.2.1";
      links.lan0 = {
        vlan = 1;
        address = "198.51.100.1";
      };
      links.up0 = {
        vlan = 2;
        address = "203.0.113.1";
      };
      endpoints = [ "198.51.100.1" ];
      dial = [
        "org-b/node-2:0"
        "org-d/node-4:0"
      ];
    };
    node2 = {
      node = "org-b/node-2";
      overlay = "192.0.2.2";
      links.lan0 = {
        vlan = 1;
        address = "198.51.100.2";
      };
      links.up0 = {
        vlan = 3;
        address = "203.0.113.129";
      };
      endpoints = [ "198.51.100.2" ];
      dial = [ "org-d/node-4:1" ];
    };
    node3 = {
      node = "org-c/node-3";
      overlay = "192.0.2.3";
      endpoints = [ ];
    };
    node4 = {
      node = "org-d/node-4";
      overlay = "192.0.2.4";
      links.down1 = {
        vlan = 2;
        address = "203.0.113.2";
      };
      links.down2 = {
        vlan = 3;
        address = "203.0.113.130";
      };
      endpoints = [
        "203.0.113.2"
        "203.0.113.130"
      ];
      dial = [ ];
    };
  };

  document = pkgs.writeText "document.json" (
    builtins.toJSON {
      overlay = [ "192.0.2.0/24" ];
      nodes = map (m: {
        name = m.node;
        addresses = [ { address = m.overlay; } ];
        endpoints = lib.imap0 (serial: address: {
          id = toString serial;
          family = "ip4";
          inherit address port;
        }) m.endpoints;
      }) (lib.attrValues members);
    }
  );

  # each member's key and the document naming them, signed by the fixed synthetic authority of the integration checks
  trust =
    pkgs.runCommand "ranet3-handoff-trust"
      {
        nativeBuildInputs = [
          jq
          openssl
          ranet3
        ];
      }
      ''
        mkdir "$out" backup
        cp ${document} document-0.json
        for i in 1 2 3 4; do
          # RFC 8410 section 7, an Ed25519 key whose seed is 32 bytes of the member's number
          { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20'; printf "\x0$i%.0s" {1..32}; } |
            openssl pkey -inform DER -out "$out/node$i.pem"
          key=$(openssl pkey -in "$out/node$i.pem" -pubout -outform DER | base64 -w0)
          # compact, sorted and with no newline at its end, as the signer renders a document
          jq -jcS --arg key "$key" --argjson i "$i" '.nodes[$i - 1].key = $key' "document-$((i - 1)).json" > "document-$i.json"
        done
        ranet3 trust init --admin-dir "$PWD/admin" --mesh handoff --backup backup --key ${../../fixtures/authority-key.pem} --out "$out/trust.cose" document-4.json
      '';

  machine = name: m: {
    imports = [ inputs.self.nixosModules.ranet3 ];

    virtualisation.cores = 1;
    virtualisation.memorySize = 768;
    virtualisation.interfaces = lib.mapAttrs (_: link: { inherit (link) vlan; }) m.links;
    networking.useDHCP = false;
    networking.interfaces = lib.mapAttrs (_: link: {
      ipv4.addresses = [
        {
          inherit (link) address;
          prefixLength = 25;
        }
      ];
    }) m.links;
    # the stream's port, which the firewall of each end otherwise refuses
    networking.firewall.allowedUDPPorts = [ 7001 ];

    environment.etc = {
      "ranet3/key.pem".source = "${trust}/${name}.pem";
      "ranet3/trust.cose".source = "${trust}/trust.cose";
    };
    environment.systemPackages = [ nftables ];
    networking.ranet3 = {
      enable = true;
      openFirewall = true;
      settings = {
        inherit (m) node;
        overlay = [ "192.0.2.0/24" ];
        auth = {
          keys = [ "/etc/ranet3/key.pem" ];
          trust = "/etc/ranet3/trust.cose";
          authority = [ authority ];
        };
        link = {
          inherit port;
          listen = true;
          endpoints = lib.imap0 (serial: _: {
            serial = toString serial;
            family = "ip4";
          }) m.endpoints;
        };
        dial.to = m.dial;
        cap = {
          babel.hello = "${toString hello}s";
          table.addresses = [ "${m.overlay}/32" ];
          route.announce = [ "${m.overlay}/32" ];
        }
        // lib.optionalAttrs (m.dial == [ ]) { transit = { }; };
      };
    };
  };
in
testers.runNixOSTest {
  name = "ranet3-handoff";

  meta.platforms = lib.platforms.linux;

  nodes = lib.mapAttrs machine (removeAttrs members [ "node3" ]);

  testScript =
    builtins.readFile ../../start-bound/start.py
    + ''
      STREAM = "${python3.interpreter} ${./stream.py}"
      HELLO = ${toString hello}
    ''
    + builtins.readFile ./test.py;
}
