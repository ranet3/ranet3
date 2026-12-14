// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// heldBy names, for a chain, set or ct timeout of kind, the holder that keeps
// nf_tables from deleting it once a transaction has flushed its owner's chains:
// by reads "chain c" for a rule of chain c, "map m" for an element of the named
// map m, "a map" for an element of a map of objects, and is empty where nothing
// holds it
type heldBy struct{ kind, by string }

// hold reads the holder of the object named name of table in the nf_tables
// family proto once a transaction has flushed each chain TableChains lists that
// flushes names, uses being a ct timeout's NFTA_OBJ_USE
func hold(conn *Conn, proto uint8, table, kind, name string, uses uint32, flushes func(chain string) bool) (heldBy, error) {
	out := heldBy{kind: kind}
	rules, err := TableRules(conn, proto, table)
	if err != nil {
		return out, err
	}
	maps, err := VerdictMaps(conn, proto, table)
	if err != nil {
		return out, err
	}
	listed, err := TableChains(conn, proto, table)
	if err != nil {
		return out, err
	}
	// user is the chain of the first rule naming the object that no flush empties, or the binder of its binding chain, and the count of the emptied chains' rules naming it
	user := func(names func(expressions []byte) bool) (string, uint32) {
		var count uint32
		for _, rule := range rules {
			switch {
			case !names(rule.Expressions):
			case !flushedWith(rule.Chain, listed, rules, flushes):
				return "chain " + binder(rule.Chain, listed, rules), count
			default:
				count++
			}
		}
		return "", count
	}
	switch kind {
	case "chain":
		out.by = Holder(name, rules, maps, listed, flushes)
	case "set":
		out.by, _ = user(func(expressions []byte) bool { return usesSet(expressions, name) })
	default:
		var attached uint32
		if out.by, attached = user(func(expressions []byte) bool { return attaches(expressions, name) }); out.by == "" && uses > attached {
			out.by = "a map"
		}
	}
	return out, nil
}

// objectUse is NFTA_OBJ_USE of a dumped object, the count of the rules and map
// elements that attach it
func objectUse(reply netlink.Message) uint32 {
	for kind, value := range reply.Attributes(SizeofNfgenmsg) {
		if kind == unix.NFTA_OBJ_USE && len(value) == 4 {
			return binary.BigEndian.Uint32(value)
		}
	}
	return 0
}

// usesSet is whether a dumped rule's expressions name the set: a lookup's,
// a dynset's or an objref map's, the expressions that bind a set
func usesSet(held []byte, set string) bool {
	attrs := map[string]uint16{"lookup": unix.NFTA_LOOKUP_SET, "dynset": unix.NFTA_DYNSET_SET_NAME, "objref": unix.NFTA_OBJREF_SET_NAME}
	for _, element := range Nested(held) {
		name, data := expressionParts(element.Value)
		attr, binds := attrs[name]
		if !binds {
			continue
		}
		for _, field := range Nested(data) {
			if field.Kind == attr && unix.ByteSliceToString(field.Value) == set {
				return true
			}
		}
	}
	return false
}

// attaches is whether a dumped rule's expressions attach the ct timeout object
// by its name
func attaches(held []byte, object string) bool {
	for _, element := range Nested(held) {
		if name, data := expressionParts(element.Value); name == "objref" {
			var timeout, named bool
			for _, field := range Nested(data) {
				switch field.Kind {
				case unix.NFTA_OBJREF_IMM_TYPE:
					timeout = len(field.Value) == 4 && binary.BigEndian.Uint32(field.Value) == unix.NFT_OBJECT_CT_TIMEOUT
				case unix.NFTA_OBJREF_IMM_NAME:
					named = unix.ByteSliceToString(field.Value) == object
				}
			}
			if timeout && named {
				return true
			}
		}
	}
	return false
}

// stays is fault, which names the object, with what holds it where anything does
func (h heldBy) stays(fault string) string {
	using := "using it"
	if h.kind == "chain" {
		using = "going to it"
	}
	switch {
	case h.by == "a map":
		return fmt.Sprintf("%s, and a map holds an element %s, so it stays until that element goes", fault, using)
	case strings.HasPrefix(h.by, "map "):
		return fmt.Sprintf("%s, and %s holds an element %s, so it stays until that element goes", fault, h.by, using)
	case h.by != "":
		return fmt.Sprintf("%s, and %s holds a rule %s, so it stays until that rule goes", fault, h.by, using)
	}
	return fault
}
