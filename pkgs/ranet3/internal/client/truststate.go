// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const trustStoreName = "trust.store"

var errTrustSizeLimit = errors.New("exceeds its size limit")

// TrustHeld is the serving snapshot, separate from the last renamed image.
type TrustHeld struct {
	Signed   []byte
	Verified trustdoc.Verified
	ReadAt   time.Time
}

type TrustMarker struct {
	Image  trustdoc.StoreImage
	Synced bool
	// Sum is the SHA-256 of the bytes this daemon last read or renamed at the path
	Sum [sha256.Size]byte
}

// TrustRecord belongs to the loader, not the serving node. A failed reload
// cannot roll back either its compromised keys or its disk marker.
type TrustRecord struct {
	List         []trustdoc.CompromisedKey
	Marker       *TrustMarker
	FailureStage statefile.Stage
}

type TrustRefusal struct {
	Reason string
	At     time.Time
	Height *uint64
	Digest string
	Family string
	Owner  string
	Other  string
}

type TrustEvent struct {
	Kind  string
	Attrs map[string]string
}

// resetFacts tells how far a reset of a compromised signer's snapshot is prepared. It is empty over any other snapshot
type resetFacts struct {
	FloorStatus        string
	StoredHeightStatus string
	FileMeshStatus     string
	ResetReady         string
	ResetWaits         string
}

type TrustResult struct {
	Start              bool
	Row                trustdoc.Row
	Decision           trustdoc.Row
	Held               *TrustHeld
	Prepared           *TrustHeld
	Offered            *TrustHeld
	Record             *TrustRecord
	Index              *trustdoc.Index
	Applies            bool
	Refused            *TrustRefusal
	Events             []TrustEvent
	NotPersisted       []trustdoc.CompromisedKey
	Failure            string
	PersistenceFailure string
	FailureStage       statefile.Stage
	CanFallback        bool
	skippedPeers       []error
	resetFacts

	// failureErr preserves the refusal cause for errors.Is while Failure is diagnostic
	failureErr error
	// duplicate identifies an authenticated offer with ambiguous host ownership
	duplicate *trustdoc.DuplicateHostError
}

// configuredFailure gives a configured file that was not read by its reason
// alone, which no path lengthens, and any other error whole
func configuredFailure(err error) string {
	var unread *trustdoc.ReadError
	if errors.As(err, &unread) {
		return "configured file " + unread.Reason
	}
	return err.Error()
}

func readTrustBytes(path string, limit int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readTrustFile(file, path, limit)
}

// readTrustFile reads an opened file of path, refusing one longer than limit
// whatever its size reads, as a stream's does
func readTrustFile(file *os.File, path string, limit int) ([]byte, error) {
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() > int64(limit) {
		return nil, fmt.Errorf("trust: %s %w", path, errTrustSizeLimit)
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, fmt.Errorf("trust: %s %w", path, errTrustSizeLimit)
	}
	return body, nil
}

func readTrustStore(path string) (trustdoc.StoreImage, []byte, bool, error) {
	raw, err := readTrustBytes(path, trustdoc.MaxStoreBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return trustdoc.StoreImage{}, nil, false, nil
	}
	if err != nil {
		return trustdoc.StoreImage{}, nil, false, err
	}
	image, err := trustdoc.DecodeStore(raw)
	return image, raw, true, err
}

// DecidesFromStore reports whether a start without a signed file has its answer
// in the trust store at path: it serves the snapshot the store holds, and it
// refuses a store it cannot read. Compromised keys alone leave nothing to serve.
func DecidesFromStore(path string) bool {
	image, _, present, err := readTrustStore(path)
	return err != nil || present && image.Verified != nil
}

func authorityKeys(cfg *config.Config) ([]trustdoc.AuthorityKey, error) {
	keys := make([]trustdoc.AuthorityKey, 0, len(cfg.Auth.Authority))
	for _, text := range cfg.Auth.Authority {
		key, err := trustdoc.ParseAuthorityKey(text)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func compromisedEntry(list []trustdoc.CompromisedKey, der []byte) (trustdoc.CompromisedKey, bool) {
	index, found := slices.BinarySearchFunc(list, der, func(entry trustdoc.CompromisedKey, key []byte) int {
		return bytes.Compare(entry.Key.DER, key)
	})
	if !found {
		return trustdoc.CompromisedKey{}, false
	}
	return list[index], true
}

func candidateList(stored []trustdoc.CompromisedKey, revoked []config.RevokedKey) ([]trustdoc.CompromisedKey, []trustdoc.CompromisedKey, error) {
	list := slices.Clone(stored)
	entries := make([]trustdoc.CompromisedKey, 0, len(revoked))
	for _, entry := range revoked {
		key, err := trustdoc.ParseAuthorityKey(entry.Key)
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, trustdoc.CompromisedKey{Key: key, Floor: entry.Height})
		index, found := slices.BinarySearchFunc(list, key.DER, func(item trustdoc.CompromisedKey, der []byte) int {
			return bytes.Compare(item.Key.DER, der)
		})
		if !found {
			list = slices.Insert(list, index, trustdoc.CompromisedKey{Key: key})
		}
	}
	if len(list) > 64 {
		return nil, nil, fmt.Errorf("config: compromised key list has %d entries, at most 64 allowed", len(list))
	}
	return list, entries, nil
}

func raiseFloors(list, entries []trustdoc.CompromisedKey, offered *TrustHeld, floor trustdoc.Family) {
	// an F below the signature floor is refused (D26) and changes no durable trust state
	if offered == nil || !offered.Verified.Key.Meets(floor) {
		return
	}
	for _, entry := range entries {
		if offered.Verified.Payload.Height < entry.Floor {
			continue
		}
		index, _ := slices.BinarySearchFunc(list, entry.Key.DER, func(item trustdoc.CompromisedKey, der []byte) int {
			return bytes.Compare(item.Key.DER, der)
		})
		list[index].Floor = max(list[index].Floor, entry.Floor)
	}
}

func eligibleAuthorities(keys []trustdoc.AuthorityKey, list []trustdoc.CompromisedKey) []trustdoc.AuthorityKey {
	eligible := make([]trustdoc.AuthorityKey, 0, len(keys))
	for _, key := range keys {
		if _, found := compromisedEntry(list, key.DER); !found {
			eligible = append(eligible, key)
		}
	}
	return eligible
}

func equalCompromised(a, b []trustdoc.CompromisedKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Key.DER, b[i].Key.DER) || a[i].Floor != b[i].Floor {
			return false
		}
	}
	return true
}

func notPersisted(list []trustdoc.CompromisedKey, marker *TrustMarker) []trustdoc.CompromisedKey {
	if marker != nil && marker.Synced {
		var owed []trustdoc.CompromisedKey
		for _, entry := range list {
			if persisted, ok := compromisedEntry(marker.Image.Compromised, entry.Key.DER); !ok || persisted.Floor < entry.Floor {
				owed = append(owed, entry)
			}
		}
		return owed
	}
	return slices.Clone(list)
}

func markerImage(held *TrustHeld, list []trustdoc.CompromisedKey) trustdoc.StoreImage {
	image := trustdoc.StoreImage{Compromised: slices.Clone(list)}
	if held != nil {
		image.Signed = held.Signed
		image.Signer = held.Verified.Key
		image.Verified = &held.Verified
	}
	return image
}

func replaceTrustMarker(path string, record *TrustRecord, image trustdoc.StoreImage, replace func(string, []byte) error, write trustWrite) error {
	var before *trustdoc.Verified
	if record.Marker != nil {
		before = record.Marker.Image.Verified
	}
	body, err := trustdoc.EncodeStore(image)
	if err != nil {
		logTrustWrite(path, write, before, image, nil, err)
		return err
	}
	err = replace(path, body)
	logTrustWrite(path, write, before, image, body, err)
	var failure *statefile.ReplaceError
	if errors.As(err, &failure) {
		if failure.Renamed {
			record.Marker = &TrustMarker{Image: image, Sum: sha256.Sum256(body)}
		}
		return err
	}
	if err == nil {
		record.Marker = &TrustMarker{Image: image, Synced: true, Sum: sha256.Sum256(body)}
	}
	return err
}

func rowTakesOffered(row trustdoc.Row) bool {
	switch row {
	case trustdoc.D2, trustdoc.D7, trustdoc.D8, trustdoc.D9, trustdoc.D20, trustdoc.D21:
		return true
	}
	return false
}

func rowRefuses(row trustdoc.Row, start bool, held, offered *TrustHeld, floor, entry uint64) bool {
	switch row {
	case trustdoc.D11, trustdoc.D13:
		return !start
	case trustdoc.D24:
		if offered == nil {
			return !start
		}
		if held != nil && offered.Verified.Payload.Mesh != held.Verified.Payload.Mesh {
			return true
		}
		return !start && floor == 0 && entry == 0
	case trustdoc.C1, trustdoc.D1, trustdoc.D5, trustdoc.D6, trustdoc.D12, trustdoc.D14, trustdoc.D16, trustdoc.D19, trustdoc.D23, trustdoc.D25, trustdoc.D26:
		return true
	}
	return false
}

type trustPersistence struct {
	replace func(string, []byte) error
	syncDir func(string) error
}

// TrustChecks are the caller's own checks of a load. Base cannot read
// membership, while Members checks the index the selected row would run.
type TrustChecks struct {
	Base    func(*config.Config) error
	Members func(*trustdoc.Index) error

	// Origin names the asker on the log line of each store write the load makes
	Origin TrustOrigin

	// key is the start's auth.keys, which New owns so that it signs with the
	// value the membership checks compared. A load without one reads its own.
	key *authKey
}

// TrustOrigin names the asker of a store write. Trigger is start, sighup,
// socket or reset, and Caller is the control socket's caller of a socket
// reload or the process of a reset.
type TrustOrigin struct {
	Trigger string
	Caller  *control.Caller
}

// authKey is auth.keys as one trust load read it. The first membership check
// that needs the key reads the file, and every later check of the load
// compares the same value or fails on the same error. No result holds it, so
// no formatted result or log line carries the key.
type authKey struct {
	keys []trustdoc.DeviceSigner
	err  error
	read bool
}

func (k *authKey) load(paths []string) ([]trustdoc.DeviceSigner, error) {
	if !k.read {
		k.keys, k.err = readAuthKey(paths)
		k.read = true
	}
	return k.keys, k.err
}

// readAuthKey is trustdoc.LoadPrivateKeys, which a test replaces to count reads.
var readAuthKey = trustdoc.LoadPrivateKeys

// syncedTrustStore writes the store as every product load does, through a synced rename
var syncedTrustStore = trustPersistence{statefile.ReplaceSynced, statefile.SyncDirectory}

// LoadTrust prepares a local decision and disk record without publishing it.
// previous is nil only at a start.
func LoadTrust(cfg *config.Config, dir string, previous *TrustRecord, serving *TrustHeld, checks *TrustChecks) (TrustResult, error) {
	return loadTrust(cfg, dir, previous, serving, checks, syncedTrustStore)
}

// loadStartTrust is the start's LoadTrust, which New calls. Beside the result
// it returns the auth.keys every membership check of the start compared, read
// once, and New signs with that key. Wherever the result applies with an index
// a membership check passed against the key, so it is not nil there.
func loadStartTrust(cfg *config.Config, dir string, persistence trustPersistence) (TrustResult, []trustdoc.DeviceSigner, error) {
	key := &authKey{}
	result, err := loadTrust(cfg, dir, nil, nil, &TrustChecks{key: key, Origin: TrustOrigin{Trigger: "start"}}, persistence)
	return result, key.keys, err
}

func loadTrust(cfg *config.Config, dir string, previous *TrustRecord, serving *TrustHeld, checks *TrustChecks, persistence trustPersistence) (TrustResult, error) {
	start := previous == nil
	path := filepath.Join(dir, trustStoreName)
	result := TrustResult{Start: start, Held: serving, Record: previous}
	var origin TrustOrigin
	if checks != nil {
		origin = checks.Origin
	}
	if err := cfg.Validate(); err != nil {
		if errors.Is(err, config.ErrAuthorityRevokedOverlap) {
			result.Row, result.Failure = trustdoc.C1, err.Error()
			if !start {
				result.Refused = &TrustRefusal{Reason: "config error", At: time.Now().UTC()}
			}
			return result, nil
		}
		return TrustResult{}, err
	}
	if len(cfg.Auth.Authority) == 0 {
		result.Failure = "config: auth.authority must contain at least one key"
		if !start {
			result.Refused = &TrustRefusal{Reason: "config error", At: time.Now().UTC()}
		}
		return result, nil
	}
	if start {
		previous = &TrustRecord{}
		image, raw, present, err := readTrustStore(path)
		if err == nil || present {
			logTrustFound(path, image, raw, present)
		}
		if err != nil {
			result.Row, result.Failure = trustdoc.D14, fmt.Sprintf("store %s unreadable: %v", path, err)
			return result, nil
		}
		if present {
			previous.List = image.Compromised
			previous.Marker = &TrustMarker{Image: image, Sum: sha256.Sum256(raw)}
			if image.Verified != nil {
				result.Held = &TrustHeld{Signed: image.Signed, Verified: *image.Verified, ReadAt: time.Now().UTC()}
			}
		}
	} else if serving == nil {
		return TrustResult{}, errors.New("trust: reload requires a serving snapshot")
	}
	if !start {
		logTrustChanged(path, previous.Marker)
	}
	result.Record = previous
	keys, err := authorityKeys(cfg)
	if err != nil {
		return TrustResult{}, err
	}
	signatureFloor, err := cfg.Auth.SignatureFloor()
	if err != nil {
		return TrustResult{}, err
	}
	list, entries, err := candidateList(previous.List, cfg.Auth.Revoked)
	if err != nil {
		result.Row, result.Failure = trustdoc.C1, err.Error()
		if !start {
			result.Refused = &TrustRefusal{Reason: "config error", At: time.Now().UTC()}
		}
		return result, nil
	}
	eligible := eligibleAuthorities(keys, list)
	var authenticated *trustdoc.Authenticated
	body, err := trustdoc.ReadSignedBytes(cfg.Auth.Trust)
	if err == nil {
		var value trustdoc.Authenticated
		if value, err = trustdoc.AuthenticateSignedFile(body, eligible); err == nil {
			authenticated = &value
		}
	}
	if err != nil {
		result.Failure = configuredFailure(err)
	}
	var overlap error
	if result.Held != nil {
		overlap = trustdoc.CheckOverlap(keys, result.Held.Verified.Payload)
	}
	if overlap == nil && authenticated != nil {
		overlap = trustdoc.CheckOverlap(keys, authenticated.Payload())
	}
	if overlap != nil {
		result.Failure = overlap.Error()
	}
	if authenticated != nil && overlap == nil {
		if verified, err := authenticated.Validate(); err == nil {
			result.Offered = &TrustHeld{Signed: body, Verified: verified, ReadAt: time.Now().UTC()}
		} else {
			errors.As(err, &result.duplicate)
			result.Failure = err.Error()
		}
	}
	fileFailure := result.Failure
	raiseFloors(list, entries, result.Offered, signatureFloor)
	var floor, entryHeight uint64
	var eligibleSigner, compromised bool
	if result.Held != nil {
		if found, ok := compromisedEntry(list, result.Held.Verified.Key.DER); ok {
			compromised, floor = true, found.Floor
		}
		for _, entry := range entries {
			if bytes.Equal(entry.Key.DER, result.Held.Verified.Key.DER) {
				entryHeight = entry.Floor
				break
			}
		}
		for _, key := range eligible {
			if bytes.Equal(key.DER, result.Held.Verified.Key.DER) {
				eligibleSigner = true
				break
			}
		}
	}
	input := trustdoc.OrderInput{Held: verifiedTrust(result.Held), Offered: verifiedTrust(result.Offered), HeldSignerEligible: eligibleSigner, HeldSignerCompromised: compromised, Floor: floor, EntryHeight: entryHeight, Overlap: overlap != nil, SignatureFloor: signatureFloor}
	if !input.Overlap {
		err := checkTrustBase(cfg)
		if err == nil && checks != nil && checks.Base != nil {
			err = checks.Base(cfg)
		}
		if err != nil {
			input.ConfigChecksRefused = true
			result.Failure = err.Error()
			result.failureErr = err
		}
	}
	var heldIndex, offeredIndex *trustdoc.Index
	var heldSkip, offeredSkip []error
	deviceKey := &authKey{}
	if checks != nil && checks.key != nil {
		deviceKey = checks.key
	}
	checkMembership := func(target *TrustHeld) error {
		index, err := trustdoc.NewIndex(target.Verified.Payload.Document)
		if err != nil {
			return err
		}
		var skip []error
		if checks != nil && checks.Members != nil {
			err = checks.Members(index)
		} else {
			key, keyErr := deviceKey.load(cfg.Auth.Keys)
			if keyErr != nil {
				return keyErr
			}
			skip, err = checkTrustMembership(cfg, key, index)
		}
		if err == nil {
			if target == result.Offered {
				offeredIndex, offeredSkip = index, skip
			} else {
				heldIndex, heldSkip = index, skip
			}
		}
		return err
	}
	provisional := trustdoc.Order(input)
	if !input.ConfigChecksRefused && !input.Overlap && (rowTakesOffered(provisional) || !rowRefuses(provisional, start, result.Held, result.Offered, floor, entryHeight)) {
		target := result.Held
		if rowTakesOffered(provisional) {
			target = result.Offered
		}
		if target != nil {
			if err := checkMembership(target); err != nil {
				input.ConfigChecksRefused = true
				result.Failure = err.Error()
				result.failureErr = err
			}
		}
	}
	result.Row = trustdoc.Order(input)
	result.Decision = result.Row
	switch result.Row {
	case trustdoc.D25:
		result.Failure = fmt.Sprintf("stored snapshot signed by a %s key below the signature floor %s", result.Held.Verified.Key.Family(), signatureFloor)
	case trustdoc.D26:
		result.Failure = fmt.Sprintf("%s signed by a %s key below the signature floor %s", cfg.Auth.Trust, result.Offered.Verified.Key.Family(), signatureFloor)
	}
	if start && rowTakesOffered(result.Row) && result.Held != nil {
		result.CanFallback = result.Held.Verified.Key.Meets(signatureFloor) && checkMembership(result.Held) == nil
	}
	if start && !rowTakesOffered(result.Row) {
		result.CanFallback = result.Held != nil && !input.ConfigChecksRefused && !input.Overlap
	}
	previous.List = list
	if previous.Marker == nil && len(list) != 0 || previous.Marker != nil && !equalCompromised(list, previous.Marker.Image.Compromised) {
		if err := replaceTrustMarker(path, previous, markerImage(result.Held, list), persistence.replace, trustWrite{origin: origin, kind: "list", row: result.Row}); err != nil {
			result.markFailure(err, "compromised keys not persisted", !rowRefuses(result.Row, start, result.Held, result.Offered, floor, entryHeight))
		}
	} else if previous.Marker != nil && !previous.Marker.Synced {
		if err := persistence.syncDir(path); err != nil {
			result.markFailure(err, "compromised keys not persisted", !rowRefuses(result.Row, start, result.Held, result.Offered, floor, entryHeight))
		} else {
			previous.Marker.Synced = true
		}
	}
	result.NotPersisted = notPersisted(list, previous.Marker)
	if result.FailureStage != "" {
		var names []string
		for _, item := range result.NotPersisted {
			names = append(names, keyFingerprint(item.Key.DER))
		}
		set := "none"
		if len(names) != 0 {
			set = strings.Join(names, ", ")
		}
		result.PersistenceFailure = fmt.Sprintf("compromised keys not persisted: %s, %s failed", set, result.FailureStage)
		if result.Row == trustdoc.D15 {
			result.Failure = result.PersistenceFailure
		}
	}
	if result.FailureStage == "" && rowTakesOffered(result.Row) {
		if err := replaceTrustMarker(path, previous, markerImage(result.Offered, list), persistence.replace, trustWrite{origin: origin, kind: "snapshot", row: result.Row, input: cfg.Auth.Trust}); err != nil {
			result.markFailure(err, "snapshot not persisted", true)
		} else {
			result.Prepared = result.Offered
		}
	}
	// A later step-1 refusal cannot reconstruct the failed stage from the
	// marker, so keep it with the loader only while a write remains owed.
	previous.FailureStage = ""
	if result.FailureStage != "" && (previous.Marker != nil && !previous.Marker.Synced ||
		len(notPersisted(previous.List, previous.Marker)) != 0) {
		previous.FailureStage = result.FailureStage
	}
	if compromised {
		result.resetFacts = judgeReset(previous.Marker, result.Held, result.Offered, result.NotPersisted, floor, entryHeight)
	}
	result.finishTrust(cfg.Auth.Trust, path, floor, entryHeight, result.Held)
	result.keepConflict(dir, persistence)
	result.Applies = result.Row != trustdoc.D15 && !rowRefuses(result.Row, start, result.Held, result.Offered, floor, entryHeight) ||
		start && result.Row == trustdoc.D15 && result.CanFallback && result.Held != nil
	if start && result.Applies && result.Offered == nil {
		warnStoredStart(cfg.Auth.Trust, fileFailure, result.Held)
	}
	served := result.Prepared
	if served == nil {
		served = result.Held
	}
	if served != nil && (result.Applies || !start) && !signerListed(served.Verified.Key.DER, cfg.Auth.Authority, list) {
		warnUnlistedSigner(path, served, result.Row)
	}
	if result.Applies {
		if result.Prepared != nil {
			result.Index = offeredIndex
		} else {
			result.Index = heldIndex
		}
		if start {
			if result.Prepared != nil {
				result.skippedPeers = offeredSkip
			} else {
				result.skippedPeers = heldSkip
			}
		}
	}
	return result, nil
}

func verifiedTrust(held *TrustHeld) *trustdoc.Verified {
	if held == nil {
		return nil
	}
	return &held.Verified
}

func (r *TrustResult) markFailure(err error, subject string, replaceRow bool) {
	var failure *statefile.ReplaceError
	if errors.As(err, &failure) {
		r.FailureStage = failure.Stage
	} else {
		r.FailureStage = statefile.StageWrite
	}
	if subject == "snapshot not persisted" {
		r.Failure = fmt.Sprintf("%s: %s failed", subject, r.FailureStage)
	}
	if replaceRow {
		r.Row = trustdoc.D15
	}
}
