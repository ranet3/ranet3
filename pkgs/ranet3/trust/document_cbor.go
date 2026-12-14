// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"encoding/base64"
	"fmt"
)

// cborNode differs from Node only where JSON stores the key as base64 text.
// Endpoints and addresses retain their backing array when converted.
type cborDocument struct {
	Nodes   []cborNode `cbor:"1,keyasint"`
	Overlay []string   `cbor:"2,keyasint,omitempty"`
}

// UnmarshalCBOR refuses too many addresses before it decodes one, since the
// decoder bounds the list of each node and not their sum. Counting into empty
// structs takes no memory for an entry.
func (d *cborDocument) UnmarshalCBOR(data []byte) error {
	var counted struct {
		Nodes []struct {
			Addresses []struct{} `cbor:"4,keyasint"`
		} `cbor:"1,keyasint"`
	}
	if err := countCBOR.Unmarshal(data, &counted); err != nil {
		return err
	}
	addresses := 0
	for _, node := range counted.Nodes {
		addresses += len(node.Addresses)
	}
	if addresses > MaxHostAddresses {
		return errHostAddresses
	}
	type members cborDocument
	return decodeCBOR.Unmarshal(data, (*members)(d))
}

type cborNode struct {
	Name      string        `cbor:"1,keyasint"`
	Key       []byte        `cbor:"2,keyasint,omitempty"`
	Endpoints []Endpoint    `cbor:"3,keyasint"`
	Addresses []HostAddress `cbor:"4,keyasint,omitempty"`
	Keys      [][]byte      `cbor:"5,keyasint,omitempty"`
}

func encodeDocumentCBOR(document Document) ([]byte, error) {
	wire, err := documentToWire(document)
	if err != nil {
		return nil, err
	}
	return marshalCBOR(wire)
}

func documentToWire(document Document) (cborDocument, error) {
	if err := document.Validate(); err != nil {
		return cborDocument{}, err
	}
	wire := cborDocument{Nodes: make([]cborNode, len(document.Nodes)), Overlay: document.Overlay}
	for i, node := range document.Nodes {
		wire.Nodes[i] = cborNode{Name: node.Name, Endpoints: node.Endpoints, Addresses: node.Addresses}
		if node.Key != nil {
			der, err := base64.StdEncoding.DecodeString(*node.Key)
			if err != nil {
				return cborDocument{}, fmt.Errorf("trust: decode validated node key: %w", err)
			}
			wire.Nodes[i].Key = der
		}
		if len(node.Keys) != 0 {
			wire.Nodes[i].Keys = make([][]byte, len(node.Keys))
			for j, text := range node.Keys {
				der, err := base64.StdEncoding.DecodeString(text)
				if err != nil {
					return cborDocument{}, fmt.Errorf("trust: decode validated node key: %w", err)
				}
				wire.Nodes[i].Keys[j] = der
			}
		}
	}
	return wire, nil
}

func decodeDocumentCBOR(body []byte) (Document, error) {
	var wire cborDocument
	if err := unmarshalCBOR(body, &wire); err != nil {
		return Document{}, err
	}
	document := documentFromWire(wire)
	if err := document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}

func documentFromWire(wire cborDocument) Document {
	document := Document{Nodes: make([]Node, len(wire.Nodes)), Overlay: wire.Overlay}
	for i, node := range wire.Nodes {
		document.Nodes[i] = Node{Name: node.Name, Endpoints: node.Endpoints, Addresses: node.Addresses}
		if node.Key != nil {
			document.Nodes[i].Key = new(base64.StdEncoding.EncodeToString(node.Key))
		}
		if len(node.Keys) != 0 {
			document.Nodes[i].Keys = make([]string, len(node.Keys))
			for j, der := range node.Keys {
				document.Nodes[i].Keys[j] = base64.StdEncoding.EncodeToString(der)
			}
		}
	}
	return document
}
