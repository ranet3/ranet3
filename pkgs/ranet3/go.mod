// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

module ranet3.com/pkgs/ranet3

go 1.27.4

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/spf13/cobra v1.10.2
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	gvisor.dev/gvisor v0.0.0-20261119000822-2d74d5c17655
	hegel.dev/go/hegel v0.11.0
	ranet3.com/pkgs/wireguard v0.0.0-00010101000000-000000000000
)

require (
	github.com/ebitengine/purego v0.12.0-alpha.2.0.20261212130616-656532334196 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/exp v0.0.0-20261211212107-2c960c75c82f // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace ranet3.com/pkgs/wireguard => ../wireguard

replace gvisor.dev/gvisor => github.com/stepbrobd/gvisor v0.0.0-20261119014715-8a3ad4c177b0
