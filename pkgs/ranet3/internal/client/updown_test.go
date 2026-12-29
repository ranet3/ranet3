// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/goldentest"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// a renamed method would drop the verbs and the view without a word, since the server finds both by assertion
var _ interface {
	control.Sink
	control.UpDownSource
} = (*Client)(nil)

// shortDialRetry brings a peer that lost its session back to dial within a test's wait
const shortDialRetry = 200 * time.Millisecond

// flaggedAt is when a flag a test writes says its node went down
var flaggedAt = time.Date(2026, 10, 12, 21, 4, 5, 0, time.UTC)

// verbGolden holds got to control's golden file name, or writes it there under -update
// the verbs' sentences are this package's, and their golden files sit beside the renders of control's own
func verbGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	goldentest.Check(t, "./internal/client", filepath.Join("..", "..", "control", "testdata", "debug", name), got)
}

// switchRecord is a reconciler or an exit as down and up drive one
// it records each stop and start with whether the flag was there at the moment
type switchRecord struct {
	mu      sync.Mutex
	flag    string
	on      []bool
	flagged []bool
}

func (s *switchRecord) set(on bool) {
	_, err := os.Stat(s.flag)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on, s.flagged = append(s.on, on), append(s.flagged, err == nil)
}

func (s *switchRecord) calls() (on, flagged []bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.on), slices.Clone(s.flagged)
}

func flagOf(c *Client) string { return filepath.Join(c.stateDir, downFlag) }

// downable is writable with the state directory dir, so down and up act on it
// it dials nothing and answers nothing, which leaves the speaker, the sessions and the two switches to show what moves
func downable(t *testing.T, dir string) (*Client, *switchRecord, *switchRecord) {
	t.Helper()
	c := writable(t)
	setServingConfig(c, &config.Config{Node: identity.MustParse("example/node")})
	if err := c.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	reconciler, translator := &switchRecord{flag: flagOf(c)}, &switchRecord{flag: flagOf(c)}
	c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error { reconciler.set(on); return nil }})
	c.SetExit(&fakeExit{enable: translator.set})
	return c, reconciler, translator
}

func TestUpRetainsDownFlagWhenSourcedEnableFails(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("sourced refusal did not read back")
	var calls []bool
	c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
		calls = append(calls, on)
		if on {
			return failure
		}
		return nil
	}})
	calls = nil
	result, err := c.Up(context.Background())
	if !errors.Is(err, failure) || len(result.Acted) != 0 ||
		c.downSince.Load() == nil || !slices.Equal(calls, []bool{true, false}) {
		t.Fatalf("failed sourced up left the node active: result %v, error %v, down %v, toggles %v", result, err, c.downSince.Load(), calls)
	}
	if _, err := os.Stat(flagOf(c)); err != nil {
		t.Fatalf("failed sourced up did not retain the persistent down flag: %v", err)
	}
}

// an up that is refused, by its admission or by a flag that stays, starts nothing of the mesh, neither during the admission nor behind it
func TestRefusedUpStartsNothingOfTheMesh(t *testing.T) {
	for name, admit := range map[string]func(flag string) error{
		"by its admission": func(string) error { return errors.New("sourced refusal did not read back") },
		// a directory that holds a file is the flag no remove takes away
		"by a flag that stays": func(flag string) error {
			return errors.Join(os.Remove(flag), os.Mkdir(flag, 0o700), os.WriteFile(filepath.Join(flag, "held"), nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := downable(t, t.TempDir())
			if _, err := c.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			admissions, during := 0, ""
			c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
				if !on {
					return nil
				}
				admissions++
				during = offTheMesh(c)
				return admit(flagOf(c))
			}})
			if result, err := c.Up(context.Background()); err == nil || admissions != 1 {
				t.Fatalf("up answered %+v and %v after %d admissions, want a refusal after one", result, err, admissions)
			}
			if after := offTheMesh(c); during != "" || after != "" || c.downSince.Load() == nil {
				t.Errorf("a refused up ran %q during its admission and %q behind it, down since %v, want nothing and the node down", during, after, c.downSince.Load())
			}
		})
	}
}

// A refused admission cannot rely on writing a flag after its state directory
// becomes unwritable, since a restart must still observe the original down.
func TestRefusedUpRetainsDurableDownWhenFlagCannotBeRestored(t *testing.T) {
	dir := t.TempDir()
	c, _, _ := downable(t, dir)
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	since := c.Status().Down.Since
	failure := errors.New("admission refused")
	c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
		if on {
			c.stateDir = filepath.Join(dir, "missing", "state")
			return failure
		}
		return nil
	}})
	if _, err := c.Up(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("refused up: %v", err)
	}
	c.stateDir = dir
	restarted := writable(t)
	if err := restarted.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if status := restarted.Status().Down; status == nil || !status.Since.Equal(since) {
		t.Errorf("restart after refused up reports %+v, want down since %s", status, since)
	}
}

func TestDownRepairsMissingFlagAfterRefusedUp(t *testing.T) {
	dir := t.TempDir()
	c, _, _ := downable(t, dir)
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	since := c.Status().Down.Since
	failure := errors.New("sourced admission refused")
	c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
		if on {
			if err := os.Remove(filepath.Join(dir, downFlag)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			c.stateDir = filepath.Join(dir, "missing", "state")
			return failure
		}
		return nil
	}})
	if _, err := c.Up(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("refused up: %v", err)
	}
	c.stateDir = dir
	if _, err := os.Stat(flagOf(c)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("externally removed flag has status %v, want absent", err)
	}
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatalf("down did not repair durable intent: %v", err)
	}
	restarted := writable(t)
	if err := restarted.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if status := restarted.Status().Down; status == nil || !status.Since.Equal(since) {
		t.Errorf("restart after down reports %+v, want down since %s", status, since)
	}
}

// a flag somebody removed while the pass ran is gone, which is all up asks of it
// the start stands, so nothing is stopped again and a restart finds the node up
func TestUpSucceedsWhereItsFlagWasRemovedDuringACommittedPass(t *testing.T) {
	dir := t.TempDir()
	c, reconciler, translator := downable(t, dir)
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	var removal error
	c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
		reconciler.set(on)
		if on {
			removal = os.Remove(filepath.Join(dir, downFlag))
		}
		return nil
	}})
	result, err := c.Up(context.Background())
	if removal != nil {
		t.Fatalf("the flag could not be removed during the pass: %v", removal)
	}
	if err != nil {
		t.Fatalf("up whose flag was removed during its committed pass answered %v, want it to succeed", err)
	}
	if !strings.Contains(result.Detail, "back on the mesh") {
		t.Errorf("up answered %+v, want the node back on the mesh", result)
	}
	if on, flagged := reconciler.calls(); !slices.Equal(on, []bool{false, false, true}) || !slices.Equal(flagged, []bool{true, true, true}) {
		t.Errorf("the reconciler was told %v with the flag there %v, want one start with the flag still there and no stop after it", on, flagged)
	}
	if on, _ := translator.calls(); !slices.Equal(on, []bool{false, true}) {
		t.Errorf("the exit was told %v, want one start and no stop after it", on)
	}
	c.dialersMu.Lock()
	speaking := c.speakerRun
	c.dialersMu.Unlock()
	if speaking == nil || c.Status().Down != nil {
		t.Errorf("up left the speaker %v and the status %+v, want the node on the mesh", speaking, c.Status().Down)
	}
	if _, err := os.Stat(flagOf(c)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the flag has status %v after up, want absent", err)
	}
	restarted := writable(t)
	if err := restarted.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if status := restarted.Status().Down; status != nil {
		t.Errorf("a fresh read of the state directory reports %+v, want the node up", status)
	}
}

// heldSessions stands in for the sessions a node holds, each with its Babel neighbor
// closing one counts it and unwinds it as serveSession would, its neighbor going with it
type heldSessions struct {
	mu      sync.Mutex
	flag    string
	release map[*ike.Session]func()
	told    map[*ike.Session]int
	// flagged is whether the flag was there at each close
	flagged []bool
}

func holdSessions(c *Client) *heldSessions {
	h := &heldSessions{flag: flagOf(c), release: map[*ike.Session]func(){}, told: map[*ike.Session]int{}}
	c.sessions.close = func(sess *ike.Session) {
		_, err := os.Stat(h.flag)
		h.mu.Lock()
		h.told[sess]++
		h.flagged = append(h.flagged, err == nil)
		release := h.release[sess]
		h.mu.Unlock()
		if release != nil {
			release()
		}
	}
	c.sessions.leave = c.sessions.close
	return h
}

// adopt puts a session under path into c's set, with its neighbor in c's speaker
func (h *heldSessions) adopt(t testing.TB, c *Client, path string) *ike.Session {
	t.Helper()
	sess := &ike.Session{}
	release, adopted := c.sessions.adoptPreferred(t, path, sess, true, func() func() {
		return c.speaker.AddPeer(sinkPeer(t, path), identity.Identity{}).Close
	})
	if !adopted {
		t.Fatalf("%s was not adopted", path)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.release[sess] = release
	return sess
}

// down writes its flag before it stops anything, and up takes it away after admission, before it starts dialing
// the flag holds the moment the status reports, and each session is told once with its Babel neighbor gone
func TestFlagIsWrittenBeforeDownActsAndRemovedAfterUpAdmission(t *testing.T) {
	c, reconciler, translator := downable(t, t.TempDir())
	sessions := holdSessions(c)
	gateway := sessions.adopt(t, c, "example/gateway:1@0")
	c.syncSpeaker()

	result, err := c.Down(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Acted, []string{"example/gateway:1@0"}) {
		t.Errorf("down reports %v, want the one session it closed", result.Acted)
	}
	for name, record := range map[string]*switchRecord{"reconciler": reconciler, "translator": translator} {
		if on, flagged := record.calls(); !slices.Equal(on, []bool{false}) || !slices.Equal(flagged, []bool{true}) {
			t.Errorf("down told the %s %v with the flag there %v, want one stop after the flag", name, on, flagged)
		}
	}
	if sessions.told[gateway] != 1 || !slices.Equal(sessions.flagged, []bool{true}) {
		t.Errorf("down told the session %d times with the flag there %v, want once after the flag", sessions.told[gateway], sessions.flagged)
	}
	c.dialersMu.Lock()
	speaking := c.speakerRun
	c.dialersMu.Unlock()
	if speaking != nil || len(c.speaker.Stats().Neighbors) != 0 || len(c.sessions.paths()) != 0 {
		t.Errorf("down left the speaker %v, %d neighbors and %d sessions", speaking, len(c.speaker.Stats().Neighbors), len(c.sessions.paths()))
	}
	body, err := os.ReadFile(flagOf(c))
	if err != nil {
		t.Fatal(err)
	}
	status := c.Status().Down
	if status == nil || strings.TrimSpace(string(body)) != status.Since.Format(time.RFC3339Nano) {
		t.Errorf("the flag holds %q and the status reports %+v", body, status)
	}

	if _, err := c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]*switchRecord{"reconciler": reconciler, "translator": translator} {
		if on, flagged := record.calls(); !slices.Equal(on, []bool{false, true}) || !slices.Equal(flagged, []bool{true, true}) {
			t.Errorf("up told the %s %v with the flag there %v, want the flag retained through admission", name, on, flagged)
		}
	}
	c.dialersMu.Lock()
	speaking = c.speakerRun
	c.dialersMu.Unlock()
	if speaking == nil || c.Status().Down != nil {
		t.Errorf("up left the speaker %v and the status %+v", speaking, c.Status().Down)
	}
	if _, err := os.Stat(flagOf(c)); err == nil {
		t.Error("up left the flag in place, so a restart would take the node down again")
	}
	// a session landing once the node is back is held, as the sweep's shut set would have refused it
	sessions.adopt(t, c, "example/gateway:1@0")
}

// a down while down and an up while up succeed and say so, moving nothing
func TestRepeatedDownAndUpSayNothingMoved(t *testing.T) {
	c, reconciler, _ := downable(t, t.TempDir())
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(flagOf(c))
	if err != nil {
		t.Fatal(err)
	}
	again, err := c.Down(context.Background())
	if err != nil || !strings.Contains(again.Detail, "already down, since "+stamp(c.Status().Down.Since)) {
		t.Errorf("a second down answered %+v (err %v)", again, err)
	}
	if second, err := os.ReadFile(flagOf(c)); err != nil || !bytes.Equal(first, second) {
		t.Errorf("a second down rewrote the flag from %q to %q (err %v)", first, second, err)
	}
	if _, err := c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, err = c.Up(context.Background())
	if err != nil || !strings.Contains(again.Detail, "already up") {
		t.Errorf("a second up answered %+v (err %v)", again, err)
	}
	if on, _ := reconciler.calls(); !slices.Equal(on, []bool{false, true}) {
		t.Errorf("the repeats told the reconciler %v, want one stop and one start", on)
	}
}

// redial, rekey, enable, the probe and the nat question need the mesh, and while the node is off it each says why
// a disable is still taken, and up leaves the subsystem it stopped stopped
func TestVerbsNeedingTheMeshAreRefusedWhileDown(t *testing.T) {
	c, reconciler, _ := downable(t, t.TempDir())
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, ask := range map[string]func() (control.Result, error){
		"redial a peer": func() (control.Result, error) { return c.Redial(ctx, "gateway", false) },
		"redial all":    func() (control.Result, error) { return c.Redial(ctx, "", true) },
		"rekey all":     func() (control.Result, error) { return c.Rekey(ctx, "", true) },
		"probe all":     func() (control.Result, error) { return c.DebugProbe(ctx, "", true) },
		"enable":        func() (control.Result, error) { return c.SetSubsystem(ctx, control.SubsystemSteering, true) },
		"nat all": func() (control.Result, error) {
			_, err := c.DebugNAT(ctx, "", true)
			return control.Result{}, err
		},
	} {
		if _, err := ask(); err == nil || !strings.Contains(err.Error(), "this node is down since") {
			t.Errorf("%s while down answered %v, want a refusal saying the node is down", name, err)
		}
	}
	if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); err != nil {
		t.Fatalf("a disable while down was refused: %v", err)
	}
	if _, err := c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if on, _ := reconciler.calls(); slices.Contains(on, true) {
		t.Errorf("up started a reconciler somebody had stopped, telling it %v", on)
	}
	if got := c.Status().Disabled; !slices.Contains(got, control.SubsystemReconciler) {
		t.Errorf("after up the status reports %v stopped, want the reconciler", got)
	}
}

// a node whose flag is there starts down, since the flag says, and hands each switch its stop as it is handed over
// its start records the flag as the cause
func TestNodeStartingFromItsFlagStopsWhatItIsHanded(t *testing.T) {
	dir := t.TempDir()
	if err := writeDownFlag(dir, flaggedAt); err != nil {
		t.Fatal(err)
	}
	c, reconciler, translator := downable(t, dir)
	for name, record := range map[string]*switchRecord{"reconciler": reconciler, "translator": translator} {
		if on, _ := record.calls(); !slices.Equal(on, []bool{false}) {
			t.Errorf("the %s handed over on a node starting down was told %v, want a stop", name, on)
		}
	}
	if status := c.Status().Down; status == nil || !status.Since.Equal(flaggedAt) {
		t.Errorf("the status of a node starting from its flag reports %+v, want down since %s", status, flaggedAt)
	}
	got := recorded(c.events, "node.down")
	if len(got) != 1 || got[0].Attrs["cause"] != control.CauseFlag || got[0].Attrs["since"] != flaggedAt.Format(time.RFC3339Nano) {
		t.Errorf("the start recorded %+v, want one down caused by the flag", got)
	}
	if last := c.DebugUpDown().Last; last == nil || !last.Down || last.Cause != control.CauseFlag {
		t.Errorf("the debug view reports the last move as %+v", last)
	}
}

func TestUpDownViewDoesNotTreatAnUnreadableFlagAsAbsent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can search a directory regardless of its mode")
	}
	dir := t.TempDir()
	c, _, _ := downable(t, dir)
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.Stat(flagOf(c)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("stat of the flag behind an unsearchable directory returned %v, want permission denied", err)
	}
	info := c.DebugUpDown()
	if info.Down == nil || info.Flagged != nil || !strings.Contains(info.FlagError, "permission denied") {
		t.Errorf("an inaccessible down flag reports %+v, want down with unknown flag presence and its error", info)
	}
}

// a node built from its flag and put back up before Run, as the socket serving before Run can, records the flag's down and then the up
func TestUpBeforeRunIsRecordedAfterTheDownTheFlagMade(t *testing.T) {
	dir := t.TempDir()
	if err := writeDownFlag(dir, flaggedAt); err != nil {
		t.Fatal(err)
	}
	c, _, _ := downable(t, dir)
	if _, err := c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, event := range c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "node.down" || kind == "node.up" }, 0) {
		got = append(got, []string{event.Kind, event.Attrs["cause"]})
	}
	if want := [][]string{{"node.down", control.CauseFlag}, {"node.up", control.CauseRequest}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the node recorded the moves %q, want %q", got, want)
	}
}

// a flag holding no time is still a request to stay down, dated by its last write
func TestFlagHoldingNoTimeKeepsTheNodeDownSinceItsLastWrite(t *testing.T) {
	dir := t.TempDir()
	flagged := filepath.Join(dir, downFlag)
	if err := os.WriteFile(flagged, []byte("maintenance\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(flagged, flaggedAt, flaggedAt); err != nil {
		t.Fatal(err)
	}
	c, _, _ := downable(t, dir)
	if status := c.Status().Down; status == nil || !status.Since.Equal(flaggedAt) {
		t.Errorf("a flag holding no time reads as %+v, want down since its last write at %s", status, flaggedAt)
	}
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	info := c.DebugUpDown()
	if info.Flagged == nil || !*info.Flagged || info.FlagError != "" || logs.Len() != 0 {
		t.Errorf("a flag holding no time reads as %+v with logs %q, want present without a warning", info, logs.String())
	}
}

// a missing state directory is made at its mode, and a path the flag cannot live under refuses the start
func TestStateDirectoryIsMadeAtItsModeAndAFileInItsPlaceRefusesTheStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "var", "lib", "ranet3")
	downable(t, dir)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != stateDirMode {
		t.Errorf("the state directory was made as %v (err %v), want a directory at %o", info, err, stateDirMode)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	flagDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(flagDir, downFlag), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"a file": file, "a flag that is a directory": flagDir} {
		if err := testClient(t).SetStateDir(path); err == nil {
			t.Errorf("a state directory at %s was taken", name)
		}
	}
}

// a down that cannot write its flag refuses, and the node stays on the mesh with nothing stopped
// a directory where the flag goes refuses the rename onto it for root as for anyone, after the flag is written beside it
func TestDownThatCannotWriteItsFlagChangesNothing(t *testing.T) {
	c, reconciler, _ := downable(t, t.TempDir())
	if err := os.Mkdir(flagOf(c), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Down(context.Background()); err == nil || !strings.Contains(err.Error(), "stays on the mesh") {
		t.Fatalf("a down that could not write its flag answered %v", err)
	}
	if on, _ := reconciler.calls(); c.Status().Down != nil || len(on) != 0 {
		t.Errorf("a refused down left the status %+v and told the reconciler %v", c.Status().Down, on)
	}
	if entries, err := os.ReadDir(c.stateDir); err != nil || len(entries) != 2 || entries[0].Name() != babelStateFile || entries[1].Name() != downFlag || !entries[1].IsDir() {
		t.Errorf("a refused down left %v in the state directory (err %v), want the Babel state and the directory in the flag's place alone", entries, err)
	}
}

// a node nobody gave a state directory refuses both verbs rather than take a down that would not outlive it
func TestClientWithoutAStateDirectoryRefusesDownAndUp(t *testing.T) {
	c := writable(t)
	for name, verb := range map[string]func(context.Context) (control.Result, error){"down": c.Down, "up": c.Up} {
		if _, err := verb(context.Background()); err == nil || !strings.Contains(err.Error(), "no state directory") {
			t.Errorf("%s without a state directory answered %v", name, err)
		}
	}
}

// each verb's answer, and the second asking of each, renders as its golden file
func TestDownAndUpRenderAsTheGoldenFiles(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	sessions := holdSessions(c)
	sessions.adopt(t, c, "example/bravo:0@0")
	sessions.adopt(t, c, "example/charlie:0@0")
	render := func(name string, verb func(context.Context) (control.Result, error)) {
		t.Helper()
		result, err := verb(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		control.RenderResult(&out, result)
		verbGolden(t, name, out.Bytes())
	}
	render("down.txt", c.Down)
	render("up.txt", c.Up)
	render("up-again.txt", c.Up)

	// the moment a second down names is the flag's, here one written before the start
	dir := t.TempDir()
	if err := writeDownFlag(dir, flaggedAt); err != nil {
		t.Fatal(err)
	}
	restarted, _, _ := downable(t, dir)
	render("down-again.txt", restarted.Down)
}

// restartNode builds node's client again from its file, its key and its trust document, as a restart reads them
// the port is the one it held, which the kernel can hand out between the two, so a bind is tried again for a while
func restartNode(t *testing.T, node *loopbackNode) *Client {
	t.Helper()
	cfg, err := config.Load(node.configPath)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := trustdoc.LoadPrivateKeys(cfg.Auth.Keys)
	if err != nil {
		t.Fatal(err)
	}
	dir := node.client.stateDir
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, keys[0].Key.(ed25519.PrivateKey), index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed restart trust: %+v, %v", loaded, err)
	}
	requested, _, err := prepareStartup(cfg, "")
	if err != nil {
		t.Fatalf("prepare restart: %v", err)
	}
	var restarted *Client
	retryPort(t, "bind again", func() (err error) {
		node.events = events.New()
		restarted, err = newClient(cfg, requested, keys[0], loaded.Index, netstack.NewRoutesOnly(), nil, node.events)
		return err
	})
	setSignedServing(restarted, cfg, dir, loaded)
	node.client = restarted
	t.Cleanup(func() { restarted.Close() })
	return restarted
}

// offTheMesh says what of the mesh c still runs, empty where it runs nothing
func offTheMesh(c *Client) string {
	c.dialersMu.Lock()
	dialers, responder, speaking, direct := len(c.dialers), c.responder != nil, c.speakerRun != nil, c.directRun != nil
	c.dialersMu.Unlock()
	sessions, neighbors := len(c.sessions.paths()), len(c.speaker.Stats().Neighbors)
	if dialers == 0 && !responder && !speaking && !direct && sessions == 0 && neighbors == 0 {
		return ""
	}
	return fmt.Sprintf("%d dialers, responder %v, speaker %v, direct sessions %v, %d sessions and %d neighbors", dialers, responder, speaking, direct, sessions, neighbors)
}

// down tells the peer its session is gone, once, and leaves nothing of the mesh running or answering
// the peer stops reaching the node's prefix, and its dials meet a hub that answers nothing
// up brings the session and the routes back
func TestDownTellsThePeerOnceAndUpPutsTheNodeBack(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	if err := alpha.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	told := map[*ike.Session]int{}
	telling := func(end func(*ike.Session)) func(*ike.Session) {
		return func(sess *ike.Session) {
			mu.Lock()
			told[sess]++
			mu.Unlock()
			end(sess)
		}
	}
	alpha.client.sessions.close, alpha.client.sessions.leave = telling(alpha.client.sessions.close), telling(alpha.client.sessions.leave)
	// no resolution leaves alpha between two sessions when down comes, since only bravo dials
	quiet := *alpha.cfg
	quiet.Dial.To = nil
	setServingConfig(alpha.client, &quiet)
	bravo.client.dialRetry = shortDialRetry
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "one session at each end and each node forwarding to the other's prefix", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1 && reaches(alpha, bravo) && reaches(bravo, alpha)
	})

	result, err := alpha.client.Down(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Acted) != 1 {
		t.Errorf("down reports %v, want the one session alpha held", result.Acted)
	}
	if what := offTheMesh(alpha.client); what != "" {
		t.Errorf("down returned with %s", what)
	}
	waitFor(t, convergeBudget, "bravo to be told its session is gone", func() bool { return len(bravo.client.sessions.paths()) == 0 })
	waitFor(t, convergeBudget, "bravo to stop reaching alpha's prefix", func() bool { return !reaches(bravo, alpha) })
	refused := alpha.client.hub.Refused()
	waitFor(t, convergeBudget, "alpha's hub to refuse bravo's dials", func() bool { return alpha.client.hub.Refused() > refused })
	if what := offTheMesh(alpha.client); what != "" {
		t.Errorf("bravo's dials found alpha with %s", what)
	}
	mu.Lock()
	for _, count := range told {
		if count != 1 {
			t.Errorf("a session alpha held was told %d times", count)
		}
	}
	mu.Unlock()
	if got := recorded(alpha.events, "node.down"); len(got) != 1 || got[0].Attrs["cause"] != control.CauseRequest || got[0].Attrs["closed"] != "1" {
		t.Errorf("down recorded %+v, want one move by a request closing one session", got)
	}

	if _, err := alpha.client.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "each node forwarding to the other's prefix again", func() bool {
		return reaches(alpha, bravo) && reaches(bravo, alpha)
	})
	if got := recorded(alpha.events, "node.up"); len(got) != 1 || got[0].Attrs["cause"] != control.CauseRequest {
		t.Errorf("up recorded %+v, want one move by a request", got)
	}
}

// a down sweeps the sessions as the shutdown does, before it stops the dialers, and a dialer whose session the sweep ends reads it as the node leaving
// see Client.stopping
func TestDownSaysNothingAboutReconnecting(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	if err := alpha.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// held open as TestShutdownSaysNothingAboutReconnecting holds it, so the dialer reaches its own check while the sweep still runs
	leaveSession := alpha.client.sessions.leave
	alpha.client.sessions.leave = func(sess *ike.Session) {
		leaveSession(sess)
		time.Sleep(200 * time.Millisecond)
	}
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})

	written := capturedLog(t)
	if _, err := alpha.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "the down to be logged once", func() bool { return written.count("control: this node is down") == 1 })
	// bravo loses its peer and says it will retry, as it should, so only the lines naming the peer of alpha count
	dialingBravo := "peer " + bravo.cfg.Node.String()
	for _, line := range written.lines("reconnecting in") {
		if strings.Contains(line, dialingBravo) {
			t.Errorf("the down wrote %q", line)
		}
	}
}

// a node restarted while down comes up down, since the moment it first went, and answers nothing
// up then puts it back on the mesh
func TestRestartWhileDownComesUpDownWithTheSameSince(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	dir := t.TempDir()
	if err := alpha.client.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	bravo.client.dialRetry = shortDialRetry
	run(t, bravo)
	_, stopAlpha := run(t, alpha)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	if _, err := alpha.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	since := alpha.client.Status().Down.Since
	stopAlpha()

	restarted := restartNode(t, alpha)
	if err := restarted.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	run(t, alpha)
	if status := restarted.Status().Down; status == nil || !status.Since.Equal(since) {
		t.Fatalf("the restart reports %+v, want down since %s", status, since)
	}
	got := recorded(alpha.events, "node.down")
	if len(got) != 1 || got[0].Attrs["cause"] != control.CauseFlag || got[0].Attrs["since"] != since.Format(time.RFC3339Nano) {
		t.Errorf("the restart recorded %+v, want one down caused by the flag", got)
	}
	refused := restarted.hub.Refused()
	waitFor(t, convergeBudget, "the restarted hub to refuse bravo's dials", func() bool { return restarted.hub.Refused() > refused })
	if what := offTheMesh(restarted); what != "" {
		t.Errorf("the node restarted down runs %s", what)
	}

	if _, err := restarted.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "both ends established again", func() bool {
		return len(restarted.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
}

// a reload while down takes the file and stays down, and the peer it adds is dialed once up puts the node back
func TestReloadWhileDownDialsANewPeerOnlyAfterUp(t *testing.T) {
	a, b, c := &listenNode{name: "a", listen: true}, &listenNode{name: "b", listen: true}, &listenNode{name: "c", listen: true}
	a.dials = []*listenNode{b}
	listenMesh(t, a, b, c)
	if err := a.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	runListen(t, a, b, c)
	waitFor(t, convergeBudget, "a's session with b", func() bool { return held(a, b) != nil })
	if _, err := a.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}

	a.dials = append(a.dials, c)
	writeListenConfig(t, a, true)
	if err := a.client.ReloadFrom(a.configPath); err != nil {
		t.Fatalf("a reload while down was refused: %v", err)
	}
	if a.client.Status().Down == nil || hasDialer(a.client, pathTo(c)) || dialerCount(a.client) != 0 {
		t.Errorf("the reload moved the node off down or dialed: down %+v, %d dialers", a.client.Status().Down, dialerCount(a.client))
	}

	if _, err := a.client.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "a's session with the peer the reload added", func() bool { return held(a, c) != nil })
}

// queuedWait is how long a test lets a goroutine park on reloadMu, and watches for what must not happen while it holds
const queuedWait = 200 * time.Millisecond

// stoppingMesh is a node a with its session with b, the file its next reload reads naming c too, and the verbs a stop
// refuses, each on a
func stoppingMesh(t *testing.T) (a, b, c *listenNode, verbs map[string]func() error) {
	a, b, c = &listenNode{name: "a", listen: true}, &listenNode{name: "b", listen: true}, &listenNode{name: "c", listen: true}
	a.dials = []*listenNode{b}
	listenMesh(t, a, b, c)
	if err := a.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	runListen(t, a, b, c)
	waitFor(t, convergeBudget, "a's session with b", func() bool { return held(a, b) != nil })
	a.dials = append(a.dials, c)
	writeListenConfig(t, a, true)
	return a, b, c, map[string]func() error{
		"up":     func() error { _, err := a.client.Up(context.Background()); return err },
		"reload": func() error { return a.client.ReloadFrom(a.configPath) },
		"redial": func() error { _, err := a.client.Redial(context.Background(), "", true); return err },
	}
}

// unmoved fails t where a dials c, which a reload would add, or replaced its session with b, which a redial would
func unmoved(t *testing.T, a, b, c *listenNode, session *ike.Session) {
	t.Helper()
	if hasDialer(a.client, pathTo(c)) {
		t.Error("the stopping node dials the peer the refused reload names")
	}
	if now := held(a, b); now != session {
		t.Error("the stopping node replaced its session, which the refused redial asks for")
	}
}

// once the daemon's stop has begun, up, reload and redial each refuse, naming the stop: a node that is up dials no peer the
// reload names and keeps its session, and a node taken down stays off the mesh
func TestUpReloadAndRedialRefuseOnceTheStopHasBegun(t *testing.T) {
	a, b, c, verbs := stoppingMesh(t)
	session := held(a, b)
	a.client.BeginStop()
	for verb, ask := range verbs {
		if err := ask(); err == nil || !strings.Contains(err.Error(), "is stopping") {
			t.Errorf("%s once the stop has begun answered %v", verb, err)
		}
	}
	unmoved(t, a, b, c, session)
	if _, err := a.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := verbs["up"](); err == nil || !strings.Contains(err.Error(), "is stopping") {
		t.Errorf("up on the node taken down once the stop had begun answered %v", err)
	}
	if what := offTheMesh(a.client); what != "" {
		t.Errorf("after up the stopping node runs %s", what)
	}
}

// a verb that holds reloadMu as the stop begins ends before BeginStop returns, and each verb queued on the lock is refused
// once it takes it, whichever of them and BeginStop queued first
func TestBeginStopWaitsOutTheVerbRunningAndRefusesTheQueued(t *testing.T) {
	a, b, c, verbs := stoppingMesh(t)
	session := held(a, b)
	// the verb running
	a.client.reloadMu.Lock()
	answers := make(map[string]chan error, len(verbs))
	for verb, ask := range verbs {
		answered := make(chan error, 1)
		answers[verb] = answered
		go func() { answered <- ask() }()
	}
	time.Sleep(queuedWait)
	begun := make(chan struct{})
	go func() {
		a.client.BeginStop()
		close(begun)
	}()
	select {
	case <-begun:
		t.Error("BeginStop returned while a verb held reloadMu")
	case <-time.After(queuedWait):
	}
	a.client.reloadMu.Unlock()
	select {
	case <-begun:
	case <-time.After(convergeBudget):
		t.Fatal("BeginStop did not return once the verb running had")
	}
	for verb, answered := range answers {
		if err := <-answered; err == nil || !strings.Contains(err.Error(), "is stopping") {
			t.Errorf("%s queued as the stop began answered %v", verb, err)
		}
	}
	unmoved(t, a, b, c, session)
}

// a node whose stop began before it ran dials nothing, answers nothing and speaks no Babel
func TestRunDialsNothingOnceTheStopHasBegun(t *testing.T) {
	alpha, _ := newLoopbackMesh(t)
	alpha.client.MarkStopping()
	run(t, alpha)
	time.Sleep(queuedWait)
	if what := offTheMesh(alpha.client); what != "" {
		t.Errorf("the node whose stop began before it ran runs %s", what)
	}
}

// a down that comes too late for the stop of a failed mesh answers with what the reconciler says that stop left, keeps its
// flag, and says so again when repeated, and so does a disable
func TestDownBehindAFailedMeshAnswersWithWhatItsStopLeft(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	left := errors.New("the kill switch still stands")
	c.SetReconciler(Reconciler{Enable: func(context.Context, bool) error { return left }, DropHold: func() {}})
	c.MarkStopping()
	for _, which := range []string{"a down", "a second down"} {
		if result, err := c.Down(context.Background()); !errors.Is(err, left) || result.Detail != "" {
			t.Errorf("%s answered %+v and %v, want %v", which, result, err, left)
		}
		if _, err := os.Stat(flagOf(c)); err != nil {
			t.Errorf("%s left no flag for the next start: %v", which, err)
		}
	}
	if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); !errors.Is(err, left) {
		t.Errorf("a disable answered %v, want %v", err, left)
	}
}

// failedMesh is a reconciler whose starts wait out their caller's wait. Once failed is set, each stop asks stopping and waits
// for the last withdrawal, which ends as ended closes, for as long as its caller does
type failedMesh struct {
	failed                   atomic.Bool
	started, stopping, ended chan struct{}
}

func (m *failedMesh) enable(wait context.Context, on bool) error {
	switch {
	case on:
		m.started <- struct{}{}
		<-wait.Done()
		return fmt.Errorf("the start was withdrawn: %w", context.Cause(wait))
	case !m.failed.Load():
		return nil
	}
	m.stopping <- struct{}{}
	select {
	case <-m.ended:
		return nil
	case <-wait.Done():
		return fmt.Errorf("the kill switch may still stand: %w", context.Cause(wait))
	}
}

func failedMeshNode(t *testing.T) (*Client, *failedMesh) {
	t.Helper()
	c, _, _ := downable(t, t.TempDir())
	mesh := &failedMesh{started: make(chan struct{}, 1), stopping: make(chan struct{}, 1), ended: make(chan struct{})}
	c.SetReconciler(Reconciler{Enable: mesh.enable, DropHold: func() {}})
	return c, mesh
}

// an up that the stop of a failed mesh overtakes marks the node down again and waits for the last withdrawal, so it does not
// say that a switch may stand which that withdrawal takes, and the stop goes on behind it
func TestUpOvertakenByTheStopOfAFailedMeshWaitsForTheLastWithdrawal(t *testing.T) {
	c, mesh := failedMeshNode(t)
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	endlessWait(c)
	raised, begun := make(chan error, 1), make(chan struct{})
	go func() {
		_, err := c.Up(context.Background())
		raised <- err
	}()
	awaited(t, "the up's start", mesh.started)
	mesh.failed.Store(true)
	go func() {
		c.BeginStop()
		close(begun)
	}()
	awaited(t, "the up to stop the reconciler again", mesh.stopping)
	close(mesh.ended)
	if err := awaited(t, "the answer of the up the stop overtook", raised); !errors.Is(err, errYielded) || strings.Contains(err.Error(), "may still stand") {
		t.Errorf("the up the stop overtook answered %v, want %v alone", err, errYielded)
	}
	awaited(t, "the stop behind the up", begun)
	if _, err := os.Stat(flagOf(c)); err != nil || !c.IsDown() {
		t.Errorf("the up the stop overtook left the node down %t and its flag %v", c.IsDown(), err)
	}
}

// an up whose start waits for no pass is refused where the daemon begins to stop during that start: the node is down again
// and its flag stays for the next start
func TestUpOvertakenByAStopWithoutAPassKeepsTheFlag(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	var calls []bool
	c.SetReconciler(Reconciler{DropHold: func() {}, Enable: func(_ context.Context, on bool) error {
		calls = append(calls, on)
		if on {
			c.MarkStopping()
		}
		return nil
	}})
	calls = nil
	if result, err := c.Up(context.Background()); err == nil || !strings.Contains(err.Error(), "this node is stopping, so it cannot go up") {
		t.Errorf("the up the stop overtook answered %+v and %v, want the refusal of a node that is stopping", result, err)
	}
	if _, err := os.Stat(flagOf(c)); err != nil || !c.IsDown() || !slices.Equal(calls, []bool{true, false}) {
		t.Errorf("the up the stop overtook left the node down %t, its flag %v and the reconciler told %v, want it down with its flag and the start taken back", c.IsDown(), err, calls)
	}
}

// an up whose start fails for a reason of its own while the daemon begins to stop answers with both on 1 line, since the
// command shows the first line of an error alone, and with the reconciler's word alone where that already names the stop
func TestUpWhoseStartFailsBesideAStopNamesBoth(t *testing.T) {
	unread := errors.New("kernel: the refusal did not read back")
	for name, test := range map[string]struct {
		answer error
		want   string
	}{
		"a reason of its own":   {unread, "control: could not go up: control: this node is stopping, so it cannot go up, and the start failed: " + unread.Error()},
		"the reconciler's stop": {kernel.ErrStopping, "control: could not go up: " + kernel.ErrStopping.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := downable(t, t.TempDir())
			if _, err := c.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			c.SetReconciler(Reconciler{DropHold: func() {}, Enable: func(_ context.Context, on bool) error {
				if !on {
					return nil
				}
				c.MarkStopping()
				return test.answer
			}})
			if result, err := c.Up(context.Background()); !errors.Is(err, test.answer) || err.Error() != test.want {
				t.Errorf("the up answered %+v and %v, want %q", result, err, test.want)
			}
			if _, err := os.Stat(flagOf(c)); err != nil || !c.IsDown() {
				t.Errorf("the up left the node down %t and its flag %v, want it down with its flag", c.IsDown(), err)
			}
		})
	}
}

// an up that fails names what its own stop left ahead of why it failed, so the first line, which is all the command shows,
// holds it also where the start failed for several reasons, each on a line of its own
func TestUpNamesWhatItsStopLeftOnTheFirstLine(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	if _, err := c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	address, route := errors.New("kernel: the address did not go in"), errors.New("kernel: the route did not go in")
	left := errors.New("kernel: the kill switch still stands")
	c.SetReconciler(Reconciler{DropHold: func() {}, Enable: func(_ context.Context, on bool) error {
		if !on {
			return left
		}
		c.MarkStopping()
		return errors.Join(address, route)
	}})
	result, err := c.Up(context.Background())
	for _, part := range []error{left, address, route} {
		if !errors.Is(err, part) {
			t.Errorf("the up answered %+v and %v, which does not hold %v", result, err, part)
		}
	}
	first, _, _ := strings.Cut(fmt.Sprint(err), "\n")
	if want := "control: this node could not go up, and its reconciler did not finish stopping: " + left.Error() +
		", after the up failed: control: this node is stopping, so it cannot go up, and the start failed: " + address.Error(); first != want {
		t.Errorf("the first line of the up's answer is %q, want %q", first, want)
	}
	if _, err := os.Stat(flagOf(c)); err != nil || !c.IsDown() {
		t.Errorf("the up left the node down %t and its flag %v, want it down with its flag", c.IsDown(), err)
	}
}

// a verb that waits for the last withdrawal of a failed mesh gives up as its caller leaves, the node's locks are free again
// and a disable stays recorded: a down, a disable of the reconciler, a repeat of it and an up on its way back
func TestStopWhoseCallerLeavesWaitsNoLongerForTheLastWithdrawal(t *testing.T) {
	disable := func(ctx context.Context, c *Client) error {
		_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false)
		return err
	}
	down := func(ctx context.Context, c *Client) error { _, err := c.Down(ctx); return err }
	for verb, test := range map[string]struct {
		before, ask func(context.Context, *Client) error
		disabled    bool
	}{
		"down":             {ask: down},
		"disable":          {ask: disable, disabled: true},
		"a second disable": {before: disable, ask: disable, disabled: true},
		"up":               {before: down, ask: func(ctx context.Context, c *Client) error { _, err := c.Up(ctx); return err }},
	} {
		t.Run(verb, func(t *testing.T) {
			c, mesh := failedMeshNode(t)
			t.Cleanup(func() { close(mesh.ended) })
			if test.before != nil {
				if err := test.before(context.Background(), c); err != nil {
					t.Fatal(err)
				}
			}
			spentWait(c)
			mesh.failed.Store(true)
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			answered := make(chan error, 1)
			go func() { answered <- test.ask(ctx, c) }()
			awaited(t, "the "+verb+" to ask for the stop", mesh.stopping)
			leave()
			if err := awaited(t, "the answer of the "+verb+" whose caller left", answered); !errors.Is(err, context.Canceled) {
				t.Errorf("the %s whose caller left answered %v, want %v", verb, err, context.Canceled)
			}
			var status control.Status
			within(t, "the status behind the "+verb, func() { status = c.Status() })
			if slices.Contains(status.Disabled, control.SubsystemReconciler) != test.disabled {
				t.Errorf("the status behind the %s lists %v as disabled, want the reconciler there %t", verb, status.Disabled, test.disabled)
			}
			within(t, "the stop behind the "+verb, c.BeginStop)
		})
	}
}

// a status, and the responder's read for each handshake that finishes, answer while a verb waits for the reconciler: a down
// for the last withdrawal of a failed mesh, an enable for its pass
func TestStatusAndResponderReadBesideAVerbThatWaits(t *testing.T) {
	for verb, test := range map[string]struct {
		disabled []control.Subsystem
		failed   bool
		ask      func(*Client) error
		waiting  func(*failedMesh) <-chan struct{}
		end      func(*Client, *failedMesh)
		want     error
	}{
		"down": {
			failed:  true,
			ask:     func(c *Client) error { _, err := c.Down(context.Background()); return err },
			waiting: func(mesh *failedMesh) <-chan struct{} { return mesh.stopping },
			end:     func(_ *Client, mesh *failedMesh) { close(mesh.ended) },
		},
		"enable": {
			disabled: []control.Subsystem{control.SubsystemReconciler},
			ask: func(c *Client) error {
				_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, true)
				return err
			},
			waiting: func(mesh *failedMesh) <-chan struct{} { return mesh.started },
			end:     func(c *Client, _ *failedMesh) { c.BeginStop() },
			want:    errYielded,
		},
	} {
		t.Run(verb, func(t *testing.T) {
			c, mesh := failedMeshNode(t)
			end := sync.OnceFunc(func() { test.end(c, mesh) })
			t.Cleanup(end)
			endlessWait(c)
			for _, name := range test.disabled {
				if _, err := c.SetSubsystem(context.Background(), name, false); err != nil {
					t.Fatal(err)
				}
			}
			mesh.failed.Store(test.failed)
			answered := make(chan error, 1)
			go func() { answered <- test.ask(c) }()
			awaited(t, "the "+verb+" to wait for the reconciler", test.waiting(mesh))
			t.Run("status", func(t *testing.T) {
				var disabled []control.Subsystem
				within(t, "the status beside the "+verb, func() { disabled = c.Status().Disabled })
				if !slices.Equal(disabled, test.disabled) {
					t.Errorf("the status beside the %s names %v as disabled, want %v", verb, disabled, test.disabled)
				}
			})
			t.Run("responder", func(t *testing.T) {
				var runs bool
				within(t, "the responder's read beside the "+verb, func() { runs = c.subsystemRunning(control.SubsystemResponder) })
				if !runs {
					t.Errorf("the responder reads that it is stopped beside the %s", verb)
				}
			})
			end()
			if err := awaited(t, "the answer of the "+verb, answered); !errors.Is(err, test.want) {
				t.Errorf("the %s answered %v, want %v", verb, err, test.want)
			}
		})
	}
}

// a disable of a reconciler already stopped hands it the stop again, which wakes it for a pass at once, so a withdrawal it
// still owes need not wait out its retry
func TestRepeatedDisableHandsTheReconcilerItsStopAgain(t *testing.T) {
	c, reconciler, _ := downable(t, t.TempDir())
	for range 2 {
		if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); err != nil {
			t.Fatal(err)
		}
	}
	if on, _ := reconciler.calls(); !slices.Equal(on, []bool{false, false}) {
		t.Errorf("two disables told the reconciler %v, want two stops", on)
	}
}
