// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

var (
	encodeCBOR = func() cbor.EncMode {
		options := cbor.CoreDetEncOptions()
		options.NilContainers = cbor.NilContainerAsEmpty
		mode, err := options.EncMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
	decodeCBOR = decoderCBOR(cbor.DupMapKeyEnforcedAPF, cbor.ExtraDecErrorUnknownField)
	// countCBOR skips the members its target does not name. Of a member written twice it reads the first, as decodeCBOR does before it refuses the second.
	countCBOR = decoderCBOR(cbor.DupMapKeyQuiet, cbor.ExtraDecErrorNone)
)

func decoderCBOR(duplicate cbor.DupMapKeyMode, unknown cbor.ExtraDecErrorCond) cbor.DecMode {
	mode, err := (cbor.DecOptions{
		DupMapKey:         duplicate,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: unknown,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		// one node may list every address of a document, and Validate holds the other arrays to MaxEntries
		MaxArrayElements: MaxHostAddresses,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}

func marshalCBOR(value any) ([]byte, error) {
	return encodeCBOR.Marshal(value)
}

func unmarshalCBOR(data []byte, value any) error {
	if err := decodeCBOR.Unmarshal(data, value); err != nil {
		return fmt.Errorf("trust: decode CBOR: %w", err)
	}
	canonical, err := marshalCBOR(value)
	if err != nil {
		return fmt.Errorf("trust: encode CBOR: %w", err)
	}
	if !bytes.Equal(data, canonical) {
		return errors.New("trust: CBOR is not deterministic")
	}
	return nil
}
