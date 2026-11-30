// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"errors"
	"fmt"
	"strings"

	"ranet3.com/pkgs/ranet3/trust"
)

// Config is cap.dns: a resolver on this host for the names of this node's
// organization under Zone, which the host's own split DNS sends to it. Its
// presence turns the resolver on.
type Config struct {
	// Zone is the DNS name the organization's members are named under, in
	// lowercase IDNA ASCII and without the root's trailing dot
	Zone string `yaml:"zone" json:"zone" toml:"zone"`
}

// Validate refuses the block where no host-only listener runs, and a zone
// that is missing or is not one DNS name every member label fits under
func (c Config) Validate() error {
	if refusal != "" {
		return errors.New(refusal)
	}
	if c.Zone == "" {
		return errors.New("dns: cap.dns needs zone, the DNS name the organization's members are named under")
	}
	if strings.HasSuffix(c.Zone, ".") || len(c.Zone) > maxZone || trust.HostName(c.Zone) != nil {
		return fmt.Errorf("dns: cap.dns zone %q is not a lowercase IDNA ASCII DNS name of at most %d octets written without the trailing dot", c.Zone, maxZone)
	}
	return nil
}
