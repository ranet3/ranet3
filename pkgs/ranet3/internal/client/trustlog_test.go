// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const storeChanged = "trust store changed since this daemon last read or wrote it"

const (
	// trustChildTimeout bounds a child process the test runs to dial the control socket
	trustChildTimeout = 30 * time.Second
	// loadBlockLimit is how long a trust load may take before it counts as waiting on the store path
	loadBlockLimit = 5 * time.Second
)

// trustLog makes the default logger write JSON lines at every level into the returned buffer until t ends
func trustLog(t *testing.T) *syncBuffer {
	t.Helper()
	written := &syncBuffer{}
	logtest.SetDefault(t, slog.New(slog.NewJSONHandler(written, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return written
}

// records is every line whose message is msg, its attributes as text and without its time
func (b *syncBuffer) records(t *testing.T, msg string) []map[string]string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []map[string]string
	decoder := json.NewDecoder(bytes.NewReader(b.buf.Bytes()))
	decoder.UseNumber()
	for decoder.More() {
		var line map[string]any
		if err := decoder.Decode(&line); err != nil {
			t.Fatal(err)
		}
		if line["msg"] != msg {
			continue
		}
		record := make(map[string]string, len(line))
		for key, value := range line {
			if key != "time" {
				record[key] = fmt.Sprint(value)
			}
		}
		found = append(found, record)
	}
	return found
}

func sha256Hex(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256Hex(body)
}

func wantOneRecord(t *testing.T, logged *syncBuffer, msg string, want map[string]string) {
	t.Helper()
	found := logged.records(t, msg)
	if len(found) != 1 || !maps.Equal(found[0], want) {
		t.Fatalf("%q lines: %v, want exactly %v", msg, found, want)
	}
}

func TestStartLogsAbsentStoreAndItsFirstSnapshotWrite(t *testing.T) {
	f := localTrustFixtureOf(t)
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D2 || result.Prepared == nil {
		t.Fatalf("first start: row %s, %v", result.Row, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	wantOneRecord(t, logged, "trust store absent", map[string]string{"level": "INFO", "msg": "trust store absent", "store": store})
	wantOneRecord(t, logged, "trust store written", map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": "start", "row": "D2",
		"input": f.cfg.Auth.Trust, "input_digest": sha256Hex(f.first),
		"after_height": "1", "after_digest": hex.EncodeToString(f.firstProof.Digest[:]), "signer": keyFingerprint(f.oldKey.DER),
		"store_sha256": fileSHA256(t, store),
	})
}

func TestStartLogsTheStoreItFoundAndWritesNothingForAnEqualFile(t *testing.T) {
	f := localTrustFixtureOf(t)
	body := f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D3 {
		t.Fatalf("start on an equal file: row %s, %v", result.Row, err)
	}
	wantOneRecord(t, logged, "trust store found", map[string]string{
		"level": "INFO", "msg": "trust store found", "store": filepath.Join(f.dir, trustStoreName), "store_sha256": sha256Hex(body),
		"height": "1", "digest": hex.EncodeToString(f.firstProof.Digest[:]), "signer": keyFingerprint(f.oldKey.DER),
	})
	if written := logged.records(t, "trust store written"); len(written) != 0 {
		t.Fatalf("start on an equal file logged writes: %v", written)
	}
}

func TestCompromisedListWriteLogsTheHeldSnapshotOnBothSides(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.newKey.DER), Height: 5}}
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D3 || result.Record.Marker == nil || len(result.Record.Marker.Image.Compromised) != 1 {
		t.Fatalf("start recording a compromised key: row %s, record %+v, %v", result.Row, result.Record, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	digest := hex.EncodeToString(f.firstProof.Digest[:])
	wantOneRecord(t, logged, "trust store written", map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "list", "trigger": "start", "row": "D3",
		"before_height": "1", "before_digest": digest, "after_height": "1", "after_digest": digest, "signer": keyFingerprint(f.oldKey.DER),
		"store_sha256": fileSHA256(t, store),
	})
}

func TestFailedSnapshotWriteLogsWarnWithStageAndNoWrittenLine(t *testing.T) {
	f := localTrustFixtureOf(t)
	refused := errors.New("rename refused")
	var attempted []byte
	persistence := trustPersistence{
		replace: func(_ string, body []byte) error {
			attempted = body
			return &statefile.ReplaceError{Stage: statefile.StageRename, Err: refused}
		},
		syncDir: statefile.SyncDirectory,
	}
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, persistence)
	if err != nil || result.Row != trustdoc.D15 {
		t.Fatalf("start whose write fails: row %s, %v", result.Row, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	wantOneRecord(t, logged, "trust store write failed", map[string]string{
		"level": "WARN", "msg": "trust store write failed", "store": store, "write": "snapshot", "trigger": "start", "row": "D2",
		"input": f.cfg.Auth.Trust, "input_digest": sha256Hex(f.first),
		"after_height": "1", "after_digest": hex.EncodeToString(f.firstProof.Digest[:]), "signer": keyFingerprint(f.oldKey.DER),
		"store_sha256": sha256Hex(attempted), "stage": "rename", "err": "rename failed: rename refused",
	})
	if written := logged.records(t, "trust store written"); len(written) != 0 {
		t.Fatalf("failed write logged success: %v", written)
	}
}

// reloadedSuccessor writes a signed successor of the fixture's held snapshot and the fixture's configuration, and returns the client, its configuration path and the held snapshot
func reloadedSuccessor(t *testing.T) (*Client, string, *TrustHeld) {
	t.Helper()
	c, path := reloadFixture(t)
	first := c.serving.Load()
	signedSuccessor(t, first.cfg.Auth.Trust, first.held, first.held.Verified.Payload.Document)
	writeConfig(t, path, first.cfg)
	// New does not call SetStateDir, and the fixture's state directory is for its other callers
	c.stateDir = ""
	return c, path, first.held
}

// wantReloadWrite holds that the reload wrote the successor once, logged under trigger with the caller fields extra
func wantReloadWrite(t *testing.T, logged *syncBuffer, c *Client, held *TrustHeld, trigger string, extra map[string]string) {
	t.Helper()
	cfg := c.serving.Load().cfg
	store := filepath.Join(c.trustDir, trustStoreName)
	stored, _, _, err := readTrustStore(store)
	if err != nil || stored.Verified == nil || stored.Verified.Payload.Height != 2 {
		t.Fatalf("stored successor: %+v, %v", stored.Verified, err)
	}
	want := map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": trigger, "row": "D7",
		"input": cfg.Auth.Trust, "input_digest": fileSHA256(t, cfg.Auth.Trust),
		"before_height": "1", "before_digest": hex.EncodeToString(held.Verified.Digest[:]),
		"after_height": "2", "after_digest": hex.EncodeToString(stored.Verified.Digest[:]), "signer": keyFingerprint(stored.Signer.DER),
		"store_sha256": fileSHA256(t, store),
	}
	maps.Copy(want, extra)
	wantOneRecord(t, logged, "trust store written", want)
	if changed := logged.records(t, storeChanged); len(changed) != 0 {
		t.Fatalf("reload of the store this daemon wrote warned of a change: %v", changed)
	}
}

func TestSignalReloadLogsItsSnapshotWriteWithoutACaller(t *testing.T) {
	c, path, held := reloadedSuccessor(t)
	logged := trustLog(t)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("successor reload: %v", err)
	}
	wantReloadWrite(t, logged, c, held, "sighup", nil)
}

// the reload is asked for from a child process, so the logged pid is the caller's the kernel reported and not the daemon's own
func TestSocketReloadLogsItsSnapshotWriteWithTheCaller(t *testing.T) {
	if socket := os.Getenv("RANET3_TEST_TRUST_RELOAD_SOCKET"); socket != "" {
		if _, err := control.Dial(socket).Reload(); err != nil {
			t.Fatalf("successor reload over the socket: %v", err)
		}
		return
	}
	c, path, held := reloadedSuccessor(t)
	c.SetConfigPath(path)
	socket := servedSocket(t, c)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	ctx, cancel := context.WithTimeout(context.Background(), trustChildTimeout)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestSocketReloadLogsItsSnapshotWriteWithTheCaller$")
	child.Env = append(os.Environ(), "RANET3_TEST_TRUST_RELOAD_SOCKET="+socket)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("reload asked by a child: %v, %s", err, output)
	}
	if child.Process.Pid == os.Getpid() {
		t.Fatal("the child is the daemon's own process")
	}
	wantReloadWrite(t, logged, c, held, "socket", map[string]string{"uid": fmt.Sprint(os.Getuid()), "pid": fmt.Sprint(child.Process.Pid)})
}

// resetFixture is a stopped node whose stored signer is compromised and whose configured file is the successor a reset takes
func resetFixture(t *testing.T) (localTrustFixture, string) {
	t.Helper()
	f := localTrustFixtureOf(t)
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	f.writeStore(t, f.oldKey, f.first, f.firstProof, []trustdoc.CompromisedKey{{Key: f.oldKey}})
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, f.configPath, f.cfg)
	return f, hex.EncodeToString(f.newProof.Digest[:])
}

func (f localTrustFixture) resetWrite(t *testing.T, store string) map[string]string {
	t.Helper()
	return map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": "reset",
		"uid": fmt.Sprint(os.Getuid()), "pid": fmt.Sprint(os.Getpid()), "input": f.cfg.Auth.Trust, "input_digest": sha256Hex(f.replacement),
		"before_height": "1", "before_digest": hex.EncodeToString(f.firstProof.Digest[:]),
		"after_height": "2", "after_digest": hex.EncodeToString(f.newProof.Digest[:]), "signer": keyFingerprint(f.newKey.DER),
	}
}

func TestResetLogsItsSnapshotWriteWithItsProcess(t *testing.T) {
	f, digest := resetFixture(t)
	logged := trustLog(t)
	if message, err := ResetTrust(f.configPath, f.dir, digest); err != nil || !strings.HasPrefix(message, "reset done: ") {
		t.Fatalf("reset: %q, %v", message, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	want := f.resetWrite(t, store)
	want["store_sha256"] = fileSHA256(t, store)
	wantOneRecord(t, logged, "trust store written", want)

	// the next start names the store the reset left, by the digest its line gave
	if _, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore); err != nil {
		t.Fatal(err)
	}
	wantOneRecord(t, logged, "trust store found", map[string]string{
		"level": "INFO", "msg": "trust store found", "store": store, "store_sha256": want["store_sha256"],
		"height": "2", "digest": want["after_digest"], "signer": want["signer"],
	})
}

func TestReloadWarnsOfAResetRunBesideTheDaemon(t *testing.T) {
	f, digest := resetFixture(t)
	store := filepath.Join(f.dir, trustStoreName)
	started := fileSHA256(t, store)
	logged := trustLog(t)
	start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || start.Row != trustdoc.D24 || start.Held == nil {
		t.Fatalf("start on a compromised stored signer: row %s, %v", start.Row, err)
	}
	if _, err := LoadTrust(f.cfg, f.dir, start.Record, start.Held, nil); err != nil {
		t.Fatal(err)
	}
	if changed := logged.records(t, storeChanged); len(changed) != 0 {
		t.Fatalf("reload of the store the start read warned of a change: %v", changed)
	}
	if _, err := ResetTrust(f.configPath, f.dir, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrust(f.cfg, f.dir, start.Record, start.Held, nil); err != nil {
		t.Fatal(err)
	}
	wantOneRecord(t, logged, storeChanged, map[string]string{
		"level": "WARN", "msg": storeChanged, "store": store,
		"last_store_sha256": started, "last_height": "1", "last_digest": hex.EncodeToString(f.firstProof.Digest[:]),
		"store_sha256": fileSHA256(t, store), "height": "2", "digest": digest, "signer": keyFingerprint(f.newKey.DER),
	})
}

func TestFailedResetWriteLogsWarnWithStageAndNoWrittenLine(t *testing.T) {
	f, digest := resetFixture(t)
	store := filepath.Join(f.dir, trustStoreName)
	before, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("disk full")
	var attempted []byte
	replace := func(_ string, body []byte) error {
		attempted = body
		return &statefile.ReplaceError{Stage: statefile.StageWrite, Err: refused}
	}
	logged := trustLog(t)
	if _, err := resetTrust(f.configPath, f.dir, digest, replace); err == nil || !strings.Contains(err.Error(), "store unchanged") {
		t.Fatalf("reset whose write fails: %v", err)
	}
	if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("failed reset changed the store: %v", err)
	}
	want := f.resetWrite(t, store)
	want["level"], want["msg"], want["stage"], want["err"] = "WARN", "trust store write failed", "write", "write failed: disk full"
	want["store_sha256"] = sha256Hex(attempted)
	wantOneRecord(t, logged, "trust store write failed", want)
	if written := logged.records(t, "trust store written"); len(written) != 0 {
		t.Fatalf("failed reset logged success: %v", written)
	}
}

func TestReloadAfterAnUnsyncedRenameWarnsNothing(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
		t.Fatal(err)
	}
	unsynced := trustPersistence{
		replace: func(path string, body []byte) error {
			if err := os.WriteFile(path, body, 0600); err != nil {
				return err
			}
			return &statefile.ReplaceError{Stage: statefile.StageDirectorySync, Renamed: true, Err: errors.New("directory sync refused")}
		},
		syncDir: statefile.SyncDirectory,
	}
	logged := trustLog(t)
	start, err := loadTrust(f.cfg, f.dir, nil, nil, nil, unsynced)
	if err != nil || start.Decision != trustdoc.D7 || start.Record.Marker == nil || start.Record.Marker.Synced || start.Held == nil {
		t.Fatalf("start whose successor rename is not synced: row %s, record %+v, %v", start.Decision, start.Record, err)
	}
	if _, err := LoadTrust(f.cfg, f.dir, start.Record, start.Held, nil); err != nil {
		t.Fatal(err)
	}
	if changed := logged.records(t, storeChanged); len(changed) != 0 {
		t.Fatalf("reload of the image this daemon renamed warned of a change: %v", changed)
	}
}

func TestReloadWarnsOfAStoreItCannotRead(t *testing.T) {
	f := localTrustFixtureOf(t)
	start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || start.Prepared == nil {
		t.Fatalf("first start: %+v, %v", start, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	if _, err := LoadTrust(f.cfg, f.dir, start.Record, start.Prepared, nil); err != nil {
		t.Fatal(err)
	}
	wantOneRecord(t, logged, "trust store unreadable at reload", map[string]string{
		"level": "WARN", "msg": "trust store unreadable at reload", "store": store, "err": "trust: " + store + " is not a regular file",
	})
}

// pastAFIFO runs load, which meets a FIFO without a writer at store, and fails t where load waits for one
func pastAFIFO(t *testing.T, store string, load func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- load() }()
	timer := time.NewTimer(loadBlockLimit)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-timer.C:
		for end := time.Now().Add(loadBlockLimit); time.Now().Before(end); {
			// a writer that opens and closes the FIFO releases a reader blocked on it, and finds none otherwise
			if writer, err := unix.Open(store, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
				unix.Close(writer)
			}
			select {
			case <-done:
				t.Fatalf("the load waited past %s on a FIFO at the store path", loadBlockLimit)
			case <-time.After(time.Millisecond):
			}
		}
		t.Fatalf("the load waited past %s with a FIFO at the store path, and no writer there released it", 2*loadBlockLimit)
	}
}

func TestStartRefusesAFIFOAtTheStoreWithoutWaitingForAWriter(t *testing.T) {
	f := localTrustFixtureOf(t)
	store := filepath.Join(f.dir, trustStoreName)
	if err := unix.Mkfifo(store, 0600); err != nil {
		t.Fatal(err)
	}
	pastAFIFO(t, store, func() error {
		if !DecidesFromStore(store) {
			return errors.New("the start would wait for a trust document over a store it has to refuse")
		}
		start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if want := "store " + store + " unreadable: trust: " + store + " is not a regular file"; err != nil || start.Row != trustdoc.D14 || start.Failure != want {
			return fmt.Errorf("start over a FIFO: row %s, failure %q, %v, want D14 and %q", start.Row, start.Failure, err, want)
		}
		return nil
	})
}

func TestReloadWarnsOfAFIFOAtTheStoreWithoutWaitingForAWriter(t *testing.T) {
	f := localTrustFixtureOf(t)
	start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || start.Prepared == nil {
		t.Fatalf("first start: %+v, %v", start, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(store, 0600); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	pastAFIFO(t, store, func() error {
		_, err := LoadTrust(f.cfg, f.dir, start.Record, start.Prepared, nil)
		return err
	})
	wantOneRecord(t, logged, "trust store unreadable at reload", map[string]string{
		"level": "WARN", "msg": "trust store unreadable at reload", "store": store, "err": "trust: " + store + " is not a regular file",
	})
}

func TestReloadWarnsOfAStoreDeletedUnderTheDaemon(t *testing.T) {
	f := localTrustFixtureOf(t)
	start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || start.Prepared == nil {
		t.Fatalf("first start: %+v, %v", start, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	written := fileSHA256(t, store)
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	if _, err := LoadTrust(f.cfg, f.dir, start.Record, start.Prepared, nil); err != nil {
		t.Fatal(err)
	}
	wantOneRecord(t, logged, storeChanged, map[string]string{
		"level": "WARN", "msg": storeChanged, "store": store,
		"last_store_sha256": written, "last_height": "1", "last_digest": hex.EncodeToString(f.firstProof.Digest[:]),
	})
}

func TestStartLogsOnlyTheDigestOfAStoreItCannotDecode(t *testing.T) {
	f := localTrustFixtureOf(t)
	store := filepath.Join(f.dir, trustStoreName)
	body := []byte("not a trust store")
	if err := os.WriteFile(store, body, 0600); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D14 {
		t.Fatalf("start on an undecodable store: row %s, %v", result.Row, err)
	}
	wantOneRecord(t, logged, "trust store found", map[string]string{"level": "INFO", "msg": "trust store found", "store": store, "store_sha256": sha256Hex(body)})
}

// A start goes on with the stored snapshot where the file at auth.trust cannot be used, and one line at warn names the file
// and what is wrong with it, whatever row keeps the snapshot. A start whose file verifies logs none.
func TestStartOnTheStoredSnapshotWarnsOfTheFile(t *testing.T) {
	const message = "start serves the stored trust snapshot, since the trust file cannot be used"
	absent := func(t *testing.T, f localTrustFixture) {
		if err := os.Remove(f.cfg.Auth.Trust); err != nil {
			t.Fatal(err)
		}
	}
	const absentReason = "configured file " + trustdoc.ReadAbsent
	refusedWrites := trustPersistence{replace: func(string, []byte) error { return os.ErrPermission }, syncDir: statefile.SyncDirectory}
	for _, tc := range []struct {
		name        string
		place       func(*testing.T, localTrustFixture)
		persistence trustPersistence
		row         trustdoc.Row
		reason      string
	}{
		{"absent", absent, syncedTrustStore, trustdoc.D13, absentReason},
		{"unverifiable", func(t *testing.T, f localTrustFixture) {
			if err := os.WriteFile(f.cfg.Auth.Trust, []byte("not signed"), 0600); err != nil {
				t.Fatal(err)
			}
		}, syncedTrustStore, trustdoc.D13, trustdoc.ErrEnvelope.Error()},
		{"absent, stored signer not listed", func(t *testing.T, f localTrustFixture) {
			absent(t, f)
			f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
		}, syncedTrustStore, trustdoc.D11, absentReason},
		{"absent, stored signer compromised", func(t *testing.T, f localTrustFixture) {
			absent(t, f)
			f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
			f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 3}}
		}, syncedTrustStore, trustdoc.D24, absentReason},
		{"absent, compromised key not stored", func(t *testing.T, f localTrustFixture) {
			absent(t, f)
			f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.newKey.DER), Height: 3}}
		}, refusedWrites, trustdoc.D15, absentReason},
		{"equal", func(*testing.T, localTrustFixture) {}, syncedTrustStore, trustdoc.D3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			tc.place(t, f)
			logged := trustLog(t)
			result, _, err := loadStartTrust(f.cfg, f.dir, tc.persistence)
			if err != nil || result.Row != tc.row || !result.Applies {
				t.Fatalf("start: row %s, applies %t, %v, want a start at %s", result.Row, result.Applies, err, tc.row)
			}
			if tc.reason == "" {
				if found := logged.records(t, message); len(found) != 0 {
					t.Fatalf("a start on a file it can use warned: %v", found)
				}
				return
			}
			wantOneRecord(t, logged, message, map[string]string{
				"level": "WARN", "msg": message, "path": f.cfg.Auth.Trust, "reason": tc.reason,
				"height": "1", "digest": hex.EncodeToString(f.firstProof.Digest[:]),
			})
		})
	}
}
