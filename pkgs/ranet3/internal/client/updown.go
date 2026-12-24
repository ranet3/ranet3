// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/statefile"
)

// This file is down and up, the verbs that take the node off the mesh and put it back.
// down is the one verb whose state outlives the process, as a flag in the state directory holding when the node went down
// down writes the flag before it acts and up retains it until sourced admission succeeds
// a crash during admission restarts down, rather than treating a refused up as durable
// the sweep is the shutdown's own leave, so taking a node down and stopping it cannot tear it down two ways

var errNoStateDir = errors.New("control: this daemon keeps no state directory, so a down could not outlive it")

// SetStateDir names the directory the down flag lives in and reads the flag, making the directory where it is missing
// a node whose flag is there comes up down, its tun, socket and metrics open and nothing else of the mesh started
// it then starts the speaker from the Babel state kept beside the flag, see startBabel
// it runs before Run and before the socket serves a verb
// the move it records for a flag therefore comes before any verb's
func (c *Client) SetStateDir(dir string) error {
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	since, down, err := readDownFlag(dir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	c.stateDir = dir
	if down {
		c.downSince.Store(&since)
		c.noteMove(true, control.CauseFlag, since, 0)
		slog.Info(fmt.Sprintf("this node is down since %s, as %s says, and ranet3 up puts it back on the mesh", stamp(since), filepath.Join(dir, downFlag)))
	}
	c.startBabel(dir)
	return nil
}

// Down takes the node off the mesh until Up puts it back, through every restart and reboot between
func (c *Client) Down(ctx context.Context) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "down", "", result, err) }()
	if c.stateDir == "" {
		return control.Result{}, errNoStateDir
	}
	c.lockAhead()
	defer c.reloadMu.Unlock()
	// a down that gets the node once the stop has begun stands between the stop and the node, so it closes as the stop would
	if c.stopBegun.Load() {
		c.sessions.hurry()
	}
	if since := c.downSince.Load(); since != nil {
		_, flagErr := os.Stat(filepath.Join(c.stateDir, downFlag))
		switch {
		case errors.Is(flagErr, fs.ErrNotExist):
			if err := writeDownFlag(c.stateDir, *since); err != nil {
				return control.Result{}, fmt.Errorf("control: the down flag could not be restored, so down intent may not survive a restart: %w", err)
			}
			c.syncStateDir()
		case flagErr != nil:
			return control.Result{}, fmt.Errorf("control: the down flag could not be checked: %w", flagErr)
		}
		// the down before can have come too late for the stop of a failed mesh, which leaves the kill switch
		if c.stopBegun.Load() {
			if err := c.stopInstalled(ctx); err != nil {
				return control.Result{}, err
			}
		}
		return control.Result{Detail: "This node was already down, since " + stamp(*since)}, nil
	}
	since := time.Now().UTC()
	if err := writeDownFlag(c.stateDir, since); err != nil {
		return control.Result{}, fmt.Errorf("control: the down flag could not be written, so this node stays on the mesh: %w", err)
	}
	c.syncStateDir()
	c.downSince.Store(&since)
	stopErr := c.stopInstalled(ctx)
	closed := c.leave()
	c.noteMove(true, control.CauseRequest, since, len(closed))
	if stopErr != nil {
		return control.Result{}, stopErr
	}
	slog.Info(fmt.Sprintf("control: this node is down, %d session(s) closed", len(closed)))
	return control.Result{Acted: closed,
		Detail: fmt.Sprintf("This node is off the mesh with %d session(s) closed, and it stays off through a restart until ranet3 up", len(closed))}, nil
}

// Up removes the flag after sourced admission and puts the node back on the mesh, a subsystem somebody disabled staying disabled.
// The node starts dialing only after that admission succeeds and the flag is gone.
func (c *Client) Up(ctx context.Context) (control.Result, error) {
	return c.up(ctx, time.Now())
}

// up is Up asked at asked, from which its wait for the reconciler's pass counts
func (c *Client) up(ctx context.Context, asked time.Time) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "up", "", control.Result{}, err) }()
	if c.stateDir == "" {
		return control.Result{}, errNoStateDir
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if err := c.refuseWhileStopping("go up"); err != nil {
		return control.Result{}, err
	}
	since := c.downSince.Load()
	if since == nil {
		return control.Result{Detail: "This node was already up"}, nil
	}
	if err := c.refuseWhilePending("go up"); err != nil {
		return control.Result{}, err
	}
	wait, done, late := c.passBudget(asked)
	if late != nil {
		return control.Result{}, fmt.Errorf("control: could not go up: %w", late)
	}
	defer done()
	flag := filepath.Join(c.stateDir, downFlag)
	if _, statErr := os.Stat(flag); errors.Is(statErr, fs.ErrNotExist) {
		if err := writeDownFlag(c.stateDir, *since); err != nil {
			return control.Result{}, fmt.Errorf("control: the down flag could not be restored before going up: %w", err)
		}
		c.syncStateDir()
	} else if statErr != nil {
		return control.Result{}, fmt.Errorf("control: the down flag could not be checked before going up: %w", statErr)
	}
	// nothing runs to adopt a session until the loops below start
	c.sessions.open()
	c.downSince.Store(nil)
	c.runningMu.Lock()
	starts := c.subsystemRunning(control.SubsystemReconciler)
	applyErr := c.applyInstalledLocked(wait)
	c.runningMu.Unlock()
	switch stopping := c.refuseWhileStopping("go up"); {
	case stopping == nil || errors.Is(applyErr, kernel.ErrStopping):
	case applyErr == nil || !starts:
		// a start that waits for no pass succeeds even where the daemon began to stop during it, and a disabled reconciler
		// was handed a stop, which the one below hands it again and then answers for
		applyErr = stopping
	default:
		// on one line, since the command shows the first line of an error alone
		applyErr = fmt.Errorf("%w, and the start failed: %w", stopping, applyErr)
	}
	if applyErr == nil {
		// a flag somebody removed during the pass is gone, which is all up asks of it
		if err := os.Remove(flag); err != nil && !errors.Is(err, fs.ErrNotExist) {
			applyErr = fmt.Errorf("control: the down flag could not be removed, so this node stays down: %w", err)
		} else {
			c.syncStateDir()
		}
	}
	if applyErr != nil {
		c.downSince.Store(since)
		c.runningMu.Lock()
		// the start's wait may have ended, so the caller's own limits the wait for the last withdrawal, as a down's does
		stopErr := c.applyInstalledLocked(ctx)
		c.runningMu.Unlock()
		c.leave()
		if stopErr != nil {
			// ahead of applyErr, which can hold several lines, since the command shows the first line of an error alone
			return control.Result{}, fmt.Errorf("control: this node could not go up, and its reconciler did not finish stopping: %w, after the up failed: %w", stopErr, applyErr)
		}
		return control.Result{}, fmt.Errorf("control: could not go up: %w", applyErr)
	}
	c.syncMesh()
	c.noteMove(false, control.CauseRequest, time.Time{}, 0)
	slog.Info("control: this node is back on the mesh")
	return control.Result{Detail: "This node is back on the mesh"}, nil
}

// stopInstalled hands a down node's reconciler and exit their stop
func (c *Client) stopInstalled(ctx context.Context) error {
	c.runningMu.Lock()
	defer c.runningMu.Unlock()
	if err := c.applyInstalledLocked(ctx); err != nil {
		return fmt.Errorf("control: this node is down but its reconciler did not finish stopping: %w", err)
	}
	return nil
}

// IsDown reports whether the node is off the mesh, as one that starts from the flag is
func (c *Client) IsDown() bool { return c.downSince.Load() != nil }

// applyInstalledLocked hands the reconciler and the exit what the node's place on the mesh asks of them
// a down node keeps the antispoof filter and can retain sourced protection
// an up node holds what its file and the stopped set say
// the filter stays, since a down node's kernel still forwards and its services still trust mesh sources
// on a start, wait limits how long the caller waits for the reconciler's pass
// the pass can outlast that wait, and a stop uses it only to wait for the last withdrawal of a failed mesh
// c.runningMu is held
func (c *Client) applyInstalledLocked(wait context.Context) error {
	up := c.downSince.Load() == nil
	if set := c.reconcilerNow().Enable; set != nil {
		if err := set(wait, up && c.subsystemRunning(control.SubsystemReconciler)); err != nil {
			return err
		}
	}
	if exit := c.exit.Load(); exit != nil {
		(*exit).SetEnabled(up)
	}
	return nil
}

// refuseWhileDown is the answer a verb that needs the mesh gets while the node is off it, and nil while it is on it
func (c *Client) refuseWhileDown(verb string) error {
	since := c.downSince.Load()
	if since == nil {
		return nil
	}
	return fmt.Errorf("control: this node is down since %s, so it cannot %s until ranet3 up puts it back on the mesh", stamp(*since), verb)
}

// noteMove records a move between up and down, for the debug view and as an event
// since is when the node went down, and closed how many sessions a down by request closed
func (c *Client) noteMove(down bool, cause string, since time.Time, closed int) {
	c.lastMove.Store(&control.UpDownChange{Down: down, Cause: cause, At: time.Now()})
	if !down {
		c.events.Emit("node.up", "", slog.String("cause", cause))
		return
	}
	attrs := []slog.Attr{slog.String("cause", cause), slog.String("since", since.Format(time.RFC3339Nano))}
	if cause == control.CauseRequest {
		attrs = append(attrs, slog.Int("closed", closed))
	}
	c.events.Emit("node.down", "", attrs...)
}

// syncStateDir makes the flag's last write or removal survive a crash, warning where the directory will not sync
// every later read already finds the flag as the verb left it, so the verb stands either way
func (c *Client) syncStateDir() {
	if err := syncDir(c.stateDir); err != nil {
		slog.Warn("the state directory did not sync, so a crash before its next write may undo the last down or up", "dir", c.stateDir, "err", err)
	}
}

// syncDir makes the last rename or removal in dir survive a crash
func syncDir(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

// writeDownFlag puts the flag in dir holding since, whole or not at all
func writeDownFlag(dir string, since time.Time) error {
	return statefile.WriteSynced(filepath.Join(dir, downFlag), []byte(since.Format(time.RFC3339Nano)+"\n"))
}

// readDownFlag reports whether the flag is in dir and when the node went down
// a flag holding no time still keeps the node down, since the file alone is the request, dated by its last write
func readDownFlag(dir string) (time.Time, bool, error) {
	path := filepath.Join(dir, downFlag)
	body, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if since, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(body))); err == nil {
		return since.UTC(), true, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false, err
	}
	slog.Warn("the down flag holds no time, so the node is down since the flag was last written", "path", path)
	return info.ModTime().UTC(), true, nil
}

// stamp writes a moment as the status and the debug views write one
func stamp(at time.Time) string { return at.UTC().Format(time.DateTime) + " UTC" }

// downStatus is the status's account of a node off the mesh, nil while it is on it
func (c *Client) downStatus() *control.Down {
	since := c.downSince.Load()
	if since == nil {
		return nil
	}
	return &control.Down{Since: *since, For: control.Duration(time.Since(*since))}
}
