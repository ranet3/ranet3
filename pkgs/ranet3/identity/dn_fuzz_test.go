// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package identity

import (
	"bytes"
	"slices"
	"testing"
)

func FuzzFromDN(f *testing.F) {
	organization := derSet(derSequence(oidOrganizationName, derUTF8String("example")))
	name := derSet(derSequence(oidCommonName, derUTF8String("gateway")))
	serial := derSet(derSequence(oidSerialNumber, derPrintableString("0")))
	f.Add([]byte{0x30})
	f.Add(derSequence(organization, name, serial))
	f.Add(derSequence(serial, derSet(derSequence(oidCommonName, derPrintableString("gateway"))), organization))
	f.Add(derSequence(organization, name, name))
	f.Add(derSequence(organization, name, derSet(derSequence(oidSerialNumber, derUTF8String("0")))))
	// a length past the content, then one in more octets than it needs
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x31})
	f.Add(slices.Concat([]byte{0x30, 0x81, byte(len(organization) + len(name) + len(serial))}, organization, name, serial))

	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 2048 {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		der = slices.Clip(der)
		id, err := FromDN(der)
		if err != nil {
			if !id.IsZero() {
				t.Fatal("rejected name retained a result")
			}
			return
		}
		written, err := id.DN()
		if err != nil {
			t.Fatalf("%x read as %q, which has no DN: %v", der, id, err)
		}
		if len(written) != len(der) {
			t.Fatalf("%x read as %q, whose DN is %x", der, id, written)
		}
		// FromDN reads the RDNs in any order and O and CN in either string type
		holds := func(oid, value []byte) bool { return bytes.Contains(der, derSet(derSequence(oid, value))) }
		if !holds(oidOrganizationName, derUTF8String(id.organization)) && !holds(oidOrganizationName, derPrintableString(id.organization)) ||
			!holds(oidCommonName, derUTF8String(id.name)) && !holds(oidCommonName, derPrintableString(id.name)) ||
			!holds(oidSerialNumber, derPrintableString(id.serial)) {
			t.Fatalf("%x read as %q, whose attributes it does not hold", der, id)
		}
		if again, err := FromDN(written); err != nil || again != id {
			t.Fatalf("the DN of %q read back as %q, %v", id, again, err)
		}
	})
}
