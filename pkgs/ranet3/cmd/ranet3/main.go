// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Command ranet3 connects a real TUN device to a ranet mesh through
// userspace IKEv2/ESP and an embedded Babel speaker. Babel exchanges control
// packets inside ESP. Address and route configuration are external unless the
// file carries a cap.table block, which turns the route reconciler on.
//
// `ranet3 daemon` is the node. Every other subcommand reads a running
// one's control socket. See cli.go.
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/version"
)

func main() {
	root := newRoot()
	w := &outputWriter{writer: os.Stdout}
	root.SetOut(w)
	help, _, _ := root.Find([]string{"help"})
	runHelp := help.Run
	help.Run = nil
	help.RunE = func(cmd *cobra.Command, args []string) error {
		target, remaining, err := root.Find(args)
		if target != nil && err == nil && len(remaining) > 0 {
			return noArguments(target, remaining)
		}
		if target == nil || err != nil {
			// a help refusal uses cobra's stderr fallback, not command output
			root.SetOut(nil)
			defer root.SetOut(w)
		}
		runHelp(cmd, args)
		return nil
	}
	err := root.Execute()
	if err == nil {
		err = w.err
	}
	if err != nil {
		// an exitCode with a stdout error has not written a diagnostic to stderr
		if code, ok := errors.AsType[exitCode](err); ok {
			if w.err != nil {
				printError(os.Stderr, os.Getenv("JOURNAL_STREAM"), w.err)
			}
			os.Exit(int(code))
		}
		printError(os.Stderr, os.Getenv("JOURNAL_STREAM"), err)
		os.Exit(1)
	}
}

// exitCode carries a process status out through cobra's error return, which is
// the only way back to main from a command body.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// options is the daemon's command line after parsing.
type options struct {
	configPath         string
	pprofAddr          string
	metricsAddr        string
	controlPath        string
	stateDir           string
	contentionProfiles bool
	level              slog.Level
}

// daemonCommand is the node itself. Its flags are its own rather than the
// root's: a reader's --control names a socket to read and this one names a
// socket to bind, and the two would share a description that fits neither.
//
// run starts the node from the options the flags came to, runDaemon unless a test reads them instead
func daemonCommand(run func(options) int) *cobra.Command {
	var o options
	var logLevel string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the ranet3 node",
		Long: `The node connects to its peers with IKEv2 and ESP, runs a Babel speaker
over those sessions, and writes the routes it learns into a kernel
routing table when the config file asks for it. The config file is TOML,
YAML or JSON, told apart by its extension: .toml, .yaml, .yml or .json.
Most other commands reach the node through its control socket.

The --state-dir flag names the directory for what outlives the process:
the flag ranet3 down leaves until ranet3 up, and the Babel router id and
seqno limit a restart starts from. A node that starts with the flag
there stays off the mesh. The daemon makes the directory with mode 0700
when it is missing.

Whoever can open the control socket runs every command, the debug
commands included.

The --pprof flag serves pprof on an address such as 127.0.0.1:6060. A CPU
profile is at /debug/pprof/profile, and this opens one as a flamegraph:

go tool pprof -http=:8081 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'

The --contention-profiles flag adds mutex and blocking profiles while
pprof is served, at a high cost in overhead.

The daemon builds everything it can refuse before it runs any of it: the
config, the control, pprof and metrics listeners, the tun, the state
directory, the antispoof filter, the exit and the route reconciler. Once it
has read the config and bound the control socket, it waits for the files
auth.keys and auth.trust name to exist before it builds the rest, however
long they take, and reads the config again at each look. Meanwhile the
socket answers a reload with the config's refusal or success, and refuses
every other command. The tun, the node's sockets, the network watch and the
parts' monitors start their own workers as they are built, and the
antispoof filter writes its chains, but nothing dials, and nothing but the
wait answers on the socket, before the build ends. A refusal or a stop
signal during the build undoes what was built and starts nothing. The
antispoof filter's chains go where the start made them and stay where an
earlier instance left them, as the kill switch and the egress translator's
chains do.
SIGINT and SIGTERM ask for a stop. On Linux SIGUSR2 asks for a restart
and a successful stop for it exits 75. A second stop signal exits at
once. A SIGHUP or SIGUSR1 that comes before the node dials is acted on
once it does.`,
		Args: noArguments,
		RunE: func(*cobra.Command, []string) error {
			if err := o.level.UnmarshalText([]byte(logLevel)); err != nil {
				return fmt.Errorf("invalid --log-level %q: log level is one of %s", logLevel, strings.Join(logLevelNames(), ", "))
			}
			if o.stateDir == "" {
				return errors.New(`invalid --state-dir "": ranet3 down needs a directory to keep its flag in`)
			}
			if code := run(o); code != 0 {
				return exitCode(code)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.configPath, "config", "c", defaultConfig, "Path to the config file")
	f.StringVar(&o.pprofAddr, "pprof", "", "Serve pprof on this address")
	f.BoolVar(&o.contentionProfiles, "contention-profiles", false, "Record lock contention profiles")
	f.StringVar(&o.metricsAddr, "metrics", "", "Serve Prometheus metrics on this address")
	f.StringVar(&o.controlPath, "control", control.DefaultSocket, "Control socket to serve or empty for none")
	f.StringVar(&o.stateDir, "state-dir", defaultStateDir, "Directory for state that outlives the process")
	f.StringVar(&logLevel, "log-level", defaultLogLevel, "Minimum log level")
	cmd.MarkFlagDirname("state-dir")
	cmd.RegisterFlagCompletionFunc("log-level", cobra.FixedCompletions(logLevelNames(), cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// logLevelNames is the levels --log-level takes by name, as slog spells them in lowercase
func logLevelNames() []string {
	levels := []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}
	names := make([]string, 0, len(levels))
	for _, level := range levels {
		names = append(names, strings.ToLower(level.String()))
	}
	return names
}

// refuseToStart reports a startup this node will not attempt at error, which
// every --log-level keeps.
func refuseToStart(err error) int {
	slog.Error("ranet3 is not starting", "err", err)
	return 1
}

// runDaemon runs the node from the production parts and answers the process
// status rather than exiting, so every deferred close runs before the process
// exits with it.
func runDaemon(opts options) int {
	slog.SetDefault(slog.New(logHandler(os.Stderr, os.Getenv("JOURNAL_STREAM"), opts.level)))
	return startDaemon(opts, production)
}

type stages struct {
	firstPassWait time.Duration
	preflight     func(kernel.Table, []netip.Prefix, string) error

	load   func(path string) (*config.Config, error)
	node   func(*config.Config, string, *events.Bus) (*client.Client, error)
	border func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error)
	exit   func(*config.Config, *client.Client, *events.Bus) (egress.Exit, error)
	kernel func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error)
	force  func()
}

var production = stages{
	firstPassWait: firstPassWait,
	load:          config.Load, preflight: kernel.PreflightSourcedStartup, node: client.New,
	border: kernelexit.NewBorderFilter, exit: newExit, kernel: kernel.New,
	force: func() { os.Exit(1) },
}

type daemonSignals struct {
	stop, reload, dump chan os.Signal
}

func notifySignals() daemonSignals {
	// one registration holds both signals of a burst in delivery order
	s := daemonSignals{stop: make(chan os.Signal, 2), reload: make(chan os.Signal, 1), dump: make(chan os.Signal, 1)}
	signal.Notify(s.stop, stopSignals...)
	signal.Notify(s.reload, syscall.SIGHUP)
	signal.Notify(s.dump, syscall.SIGUSR1)
	return s
}

func (s daemonSignals) close() {
	signal.Stop(s.stop)
	signal.Stop(s.reload)
	signal.Stop(s.dump)
}

func startDaemon(opts options, s stages) int {
	if err := fipsOnlyStartupError(); err != nil {
		return refuseToStart(err)
	}
	signals := notifySignals()
	defer signals.close()
	returned := make(chan struct{})
	defer close(returned)
	asked, request := context.WithCancelCause(context.Background())
	defer request(nil)
	go watchSignals(returned, signals.stop, request, s.force)
	d, err := assemble(opts, s, asked.Done())
	if err != nil {
		return refuseToStart(err)
	}
	if asked.Err() != nil {
		// a stop in the key wait logs its own line before the bus exists
		if d.bus != nil {
			slog.Info("stopping while the start builds, so it undoes what it built")
		}
		return stopStatus(context.Cause(asked), d.close())
	}
	return d.run(asked, signals, s.firstPassWait)
}

func stopStatus(cause error, failed bool) int {
	if failed {
		return 1
	}
	if errors.Is(cause, kernel.ErrRestart) {
		return restartStatus
	}
	return 0
}

// daemon holds the parts a start built, each nil where the flags or the file
// ask for none
type daemon struct {
	opts                    options
	cfg                     *config.Config
	bus                     *events.Bus
	node                    *client.Client
	pprof, metrics, control net.Listener
	border                  *kernelexit.BorderFilter
	exit                    egress.Exit
	routes                  *kernel.Reconciler
}

// assemble builds every part of the daemon that can refuse and hands the node
// the antispoof filter, the exit and the reconciler. It runs none of them, but
// the constructors start the workers of their own, the tun's, the hub's, the
// network watch and the parts' monitors, and the antispoof filter's first pass
// writes its chains. A refusal closes what was built, which stops and waits
// for each of those workers. Nothing dials, and nothing but the wait for the
// key and the trust document serves the control socket, before it returns.
func assemble(opts options, s stages, asked <-chan struct{}) (*daemon, error) {
	d := &daemon{opts: opts}
	if err := d.build(s, asked); err != nil {
		d.close()
		return nil, err
	}
	if d.border != nil {
		d.node.SetBorder(d.border)
	}
	if d.exit != nil {
		if err := d.node.SetExit(d.exit); err != nil {
			d.close()
			return nil, err
		}
	}
	if d.routes != nil {
		d.node.SetReconciler(client.ReconcilerOf(d.routes))
	}
	return d, nil
}

// build makes each part of d in turn and stops at the first refusal. A stop
// while it waits for the key or the trust document leaves the rest unbuilt,
// which the start then reads from asked.
func (d *daemon) build(s stages, asked <-chan struct{}) (err error) {
	if d.cfg, err = s.load(d.opts.configPath); err != nil {
		return err
	}
	// before the wait, which answers on it
	if d.control, err = bindControl(d.opts.controlPath); err != nil {
		return err
	}
	waited, err := d.await(s.load, asked)
	if !waited || err != nil {
		return err
	}
	// Refuse capacity and foreign ownership before the node or border can
	// create a managed kernel object. The reconciler checks both again after
	// construction to catch changes between the two reads.
	if table := d.cfg.ReconcilerTable(); table != nil && table.Sourced != nil {
		if err := s.preflight(*table, d.cfg.Routes().Announced(), netstack.IntendedTUNName(d.cfg.Link.TUN)); err != nil {
			return err
		}
	}
	d.bus = events.New()
	// an address an operator named that cannot be bound refuses the start
	if d.opts.pprofAddr != "" {
		if d.pprof, err = net.Listen("tcp", d.opts.pprofAddr); err != nil {
			return fmt.Errorf("pprof: %w", err)
		}
	}
	if d.opts.metricsAddr != "" {
		if d.metrics, err = net.Listen("tcp", d.opts.metricsAddr); err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
	}
	if d.node, err = s.node(d.cfg, d.opts.stateDir, d.bus); err != nil {
		return err
	}
	// The reload verb re-reads the file this daemon was started with, so the
	// socket and SIGHUP ask for the same thing rather than the socket guessing
	// at a default path.
	d.node.SetConfigPath(d.opts.configPath)
	// read before either switch is handed over, so neither sees a node starting down as up
	if err = d.node.SetStateDir(d.opts.stateDir); err != nil {
		return err
	}
	// The antispoof filter's chains are on before the reconciler routes
	// anything into the tun, and go only once the reconciler has withdrawn
	// those routes and the mesh has closed, so nothing forwards into the mesh
	// while they are gone. down leaves the filter running, since the kernel still forwards and the host's
	// services still trust mesh sources. A platform with no backend for it
	// builds no filter.
	if d.border, err = s.border(d.cfg.Border(), d.node.BorderRuntime()); err != nil {
		return err
	}
	// Each platform's build carries one exit, or refuses cap.egress here.
	if d.cfg.Egress() != nil {
		if d.exit, err = s.exit(d.cfg, d.node, d.bus); err != nil {
			return err
		}
	}
	// The reconciler is one capability, so a deployment that configures its
	// device externally writes no cap.table and gets none of this. The half
	// the file could not say is the node's own to answer, so the node answers
	// it (see client.KernelRuntime).
	if table := d.cfg.ReconcilerTable(); table != nil {
		if d.routes, err = s.kernel(*table, d.node.KernelRuntime(), d.border.Routes(d.node.Mesh.Routes)); err != nil {
			return err
		}
	}
	return nil
}

// close undoes what build built, with none of it run: the reconciler, the
// exit and the antispoof filter close without a withdrawal, but for the
// antispoof chains the first pass made, and then the node closes its tun and
// the listeners close. What an earlier instance's antispoof filter, kill
// switch and translator left stays. No close
// reads another part, so the order sets nothing. It reports whether a close
// failed.
func (d *daemon) close() (failed bool) {
	if d.routes != nil {
		failed = logged("kernel", d.routes.Close()) || failed
	}
	if d.exit != nil {
		failed = logged("egress", d.exit.Close()) || failed
		if d.node != nil {
			d.node.ExitStopped()
		}
	}
	if d.border != nil {
		failed = logged("antispoof", d.border.Close()) || failed
	}
	if d.node != nil {
		failed = logged("client", d.node.Close()) || failed
	}
	d.closeListeners()
	return failed
}

func (d *daemon) closeListeners() {
	for _, listener := range []net.Listener{d.control, d.metrics, d.pprof} {
		if listener != nil {
			_ = listener.Close()
		}
	}
}

// serveHTTP serves handler on listener until it closes
func serveHTTP(listener net.Listener, handler http.Handler) error {
	server := &http.Server{Handler: handler, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)}
	return server.Serve(listener)
}

func logged(part string, err error) bool {
	if err != nil {
		slog.Error("daemon part failed, so the exit status is 1", "part", part, "err", err)
	}
	return err != nil
}

func (d *daemon) run(asked context.Context, signals daemonSignals, wait time.Duration) int {
	var failed atomic.Bool
	fail := func(part string, err error) {
		logged(part, err)
		failed.Store(true)
	}
	ctx, cancelFor := context.WithCancelCause(context.Background())
	stop := stopFor(d.node.MarkStopping, cancelFor)
	cancel := func() { stop(nil) }
	defer cancel()
	mesh := d.node.Mesh
	go func() {
		select {
		case <-asked.Done():
			stop(context.Cause(asked))
		case <-ctx.Done():
		}
	}()
	go cancelOnMeshFailure(ctx, mesh.Failed(), &failed, stop)

	var served sync.WaitGroup
	defer func() {
		d.closeListeners()
		served.Wait()
	}()
	serve := func(name string, listener net.Listener, on func(net.Listener) error) {
		served.Go(func() {
			if err := on(listener); err != nil && !errors.Is(err, net.ErrClosed) {
				fail(name, err)
			}
		})
	}
	if d.pprof != nil {
		if d.opts.contentionProfiles {
			runtime.SetMutexProfileFraction(1)
			runtime.SetBlockProfileRate(1)
		}
		slog.Info(fmt.Sprintf("pprof listening on http://%s/debug/pprof/", d.pprof.Addr()))
		serve("pprof", d.pprof, func(l net.Listener) error { return serveHTTP(l, http.DefaultServeMux) })
	}
	// A separate listener from pprof: a fleet node wants metrics scraped
	// without exposing a profiler, and a profiling run wants the profiler
	// without rewiring monitoring.
	if d.metrics != nil {
		mux := http.NewServeMux()
		mux.Handle("/metrics", d.node.MetricsHandler())
		slog.Info(fmt.Sprintf("metrics listening on http://%s/metrics", d.metrics.Addr()))
		serve("metrics", d.metrics, func(l net.Listener) error { return serveHTTP(l, mux) })
	}

	stopBorder := func(error) {}
	if d.border != nil {
		borderCtx, cancelBorder := context.WithCancelCause(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			// the error is the withdrawal failing, which leaves the chains in
			// the host's ruleset and is no clean exit
			if err := d.border.Run(borderCtx); err != nil {
				fail("antispoof", err)
			}
		}()
		stopBorder = func(cause error) {
			cancelBorder(cause)
			<-done
		}
		slog.Info(fmt.Sprintf("antispoof filter in %s, inside %s", d.border.Where(), strings.Join(d.border.Inside(), " ")))
	}

	var withdrawals sync.WaitGroup
	var firstPass <-chan struct{}
	if routes := d.routes; routes != nil {
		withdrawals.Go(func() {
			// This error is the withdrawal failing as often as it is the
			// reconcile: routes left behind in the kernel after shutdown are
			// exactly what an operator must not be told was a clean exit.
			if err := routes.Run(ctx); err != nil {
				fail("kernel", err)
			}
		})
		// The table is read back from the reconciler rather than from the
		// config, which has not had its defaults applied yet and reads zero on
		// a platform that has no tables at all.
		slog.Info(fmt.Sprintf("tun device %s ready with %d queues, reconciling its routes into %s",
			mesh.Name, mesh.QueueCount(), routes.Where()))
		if mode := d.cfg.ReconcilerTable().Mode(); routes.Table().Sourced != nil || mode != nil && mode.Refuses() {
			firstPass = routes.FirstPass()
		}
	} else {
		// no reconciler runs to delete a kill switch an earlier instance left, which holds the host's traffic whatever this file asks, or its overlay holds where they outlive it
		kernel.DeleteFallback(d.cfg.Overlay)
		kernel.WarnHeldOverlay(d.cfg.Overlay)
		slog.Info(fmt.Sprintf("tun device %s ready with %d queues, configure its addresses and kernel routes externally",
			mesh.Name, mesh.QueueCount()))
	}
	dials := awaitFirstPass(ctx, firstPass, wait)
	if dials && d.routes != nil && d.routes.Table().Sourced != nil {
		if err := admitSourcedStart(firstPass, d.routes.FirstPassError, wait, stop); err != nil {
			fail("kernel", err)
			dials = false
		}
	}
	// the exit's run, which returns only once the mesh has closed, so nothing
	// that closes the mesh waits for it
	var exits sync.WaitGroup
	if exit := d.exit; exit != nil {
		exits.Go(func() {
			// As with the reconciler, this error is the end failing as often as
			// the pass: a translation rule a failed withdrawal or stop left in
			// the host's packet filter must never be reported to an operator as
			// a clean exit. The kernel exit's stopped rules, left on purpose
			// where the tun outlives the mesh, are a clean end it warns of.
			if err := exit.Run(ctx); err != nil {
				fail("egress", err)
			}
			// the limit a node sets for its exit goes once the exit has stopped
			d.node.ExitStopped()
		})
		status := exit.Status()
		// the userspace exit owns no space on the host, and its backend's name says where it translates
		slog.Info(fmt.Sprintf("egress translating for %d prefixes in %s", len(d.cfg.Egress().Advertise), cmp.Or(status.Where, status.Backend)))
	}

	// The reconciler has to finish withdrawing while the TUN still exists,
	// and client.Run destroys it as soon as its own context is done. So the
	// mesh runs on a context canceled only once the reconciler has returned, but
	// the signal context still stops both, just in that order.
	meshCtx, stopMesh := context.WithCancel(context.Background())
	defer stopMesh()
	go func() {
		<-ctx.Done()
		announceStop(d.node.BeginStop, d.bus, context.Cause(ctx))
		withdrawals.Wait()
		stopMesh()
	}()

	if dials {
		// The control socket is served once the node may dial, so no verb
		// reaches the node before then. Reads answer until it closes.
		if d.control != nil {
			slog.Info("control socket listening on " + d.opts.controlPath)
			serve("control", d.control, func(l net.Listener) error { return control.Serve(l, d.node) })
		}
		// a SIGHUP that came during the start is read here, once the node may dial
		go read(ctx, signals.reload, func() {
			if err := d.node.ReloadFrom(d.opts.configPath); err != nil {
				slog.Warn("reload failed", "err", err)
			}
		})
		// Route installs and retractions and neighbor up and down transitions
		// are also logged as they happen.
		go read(ctx, signals.dump, func() {
			routes := mesh.Routes.Debug()
			if len(routes) == 0 {
				slog.Info("routes: (none installed)")
				return
			}
			slog.Info("routes:")
			for _, r := range routes {
				slog.Info("  " + r)
			}
		})
		d.bus.Emit("daemon.started", "", slog.String("version", version.String()), slog.String("config", d.opts.configPath))
		// Run dials nothing where the stop began since the wait ended
		if err := d.node.Run(meshCtx); err != nil {
			fail("client", err)
		}
	}
	// Whichever side stopped first, stop the other. A start that never dialed
	// has not run the mesh, so the stop closes it here, for the exit to return.
	stopInOrder(cancel, func() {
		withdrawals.Wait()
		if !dials {
			if err := d.node.Close(); err != nil {
				fail("client", err)
			}
		}
		exits.Wait()
	}, func() { stopBorder(context.Cause(ctx)) })
	return stopStatus(context.Cause(ctx), failed.Load())
}

// admitSourcedStart accepts a successful pass even if it ended just after
// the wait expired. Otherwise it stops the run for kernel.ErrStartRefused.
func admitSourcedStart(firstPass <-chan struct{}, result func() error, wait time.Duration, stop context.CancelCauseFunc) error {
	var err error
	select {
	case <-firstPass:
		err = result()
	default:
		err = fmt.Errorf("sourced protection did not finish its first pass within %s", wait)
	}
	if err != nil {
		stop(kernel.ErrStartRefused)
	}
	return err
}

// awaitFirstPass reports whether the start goes on to dial. firstPass is nil
// where the capability asks for no wait, and the pass writes the kill switch
// where it does not fail.
func awaitFirstPass(ctx context.Context, firstPass <-chan struct{}, wait time.Duration) bool {
	if firstPass != nil {
		select {
		case <-firstPass:
		case <-ctx.Done():
		case <-time.After(wait):
			slog.Warn("kernel's first pass has not ended within the wait", "waited", wait)
		}
	}
	return ctx.Err() == nil
}

func read(ctx context.Context, signals <-chan os.Signal, act func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			act()
		}
	}
}

// stopInOrder ends a daemon whose mesh has stopped: it cancels the reconciler
// and the translator, waits for both to end, the reconciler's routes withdrawn
// and the translator's chains withdrawn or left as a stopped translator's
// rules, and only then stops the antispoof filter, so no route into the tun
// outlives it. The filter withdraws its chains then, and leaves them where the
// stop is for the mesh's failure.
func stopInOrder(cancel context.CancelFunc, wait, stopBorder func()) {
	cancel()
	wait()
	stopBorder()
}

// stopFor ends the run's context for a cause once refuse has set the node
// refusing up, reload and redial, so none starts as the stop withdraws
func stopFor(refuse func(), cancel context.CancelCauseFunc) context.CancelCauseFunc {
	return func(cause error) {
		refuse()
		cancel(cause)
	}
}

// announceStop emits daemon.stopping only once the node refuses up, reload and redial
func announceStop(beginStop func(), bus *events.Bus, cause error) {
	beginStop()
	word := "stop"
	switch cause {
	case kernel.ErrRestart:
		word = "restart"
	case kernel.ErrMeshFailed:
		word = "failure"
	case kernel.ErrStartRefused:
		word = "refusal"
	}
	bus.Emit("daemon.stopping", "", slog.String("cause", word))
	bus.Close()
}

// bindControl binds the socket path names, so a path an operator named and
// this node cannot bind refuses the startup instead of leaving a node nobody
// has a way to ask anything. The default path is the one case that warns and
// carries on, since a node carries traffic without its diagnostics.
// --control "" is the opt-out.
// a nil listener and no error is a node running without a socket
func bindControl(path string) (net.Listener, error) {
	if path == "" {
		return nil, nil
	}
	listener, err := control.Listen(path)
	switch {
	case err != nil && path == control.DefaultSocket:
		slog.Warn("running without a control socket, so the subcommands have nothing to read", "err", err)
		return nil, nil
	case err != nil:
		return nil, err
	}
	return listener, nil
}

func watchSignals(done <-chan struct{}, signals <-chan os.Signal, cancel context.CancelCauseFunc, force func()) {
	select {
	case first := <-signals:
		if first == syscall.SIGUSR2 {
			cancel(kernel.ErrRestart)
		} else {
			cancel(nil)
		}
	case <-done:
		return
	}
	select {
	case <-signals:
	case <-done:
		return
	}
	slog.Error("second signal, exiting with status 1 without finishing shutdown")
	force()
}

// cancelOnMeshFailure keeps the cause of a cancel before the mesh's failure, since a context's first cancel wins
func cancelOnMeshFailure(ctx context.Context, meshFailed <-chan struct{}, failed *atomic.Bool, cancel context.CancelCauseFunc) {
	select {
	case <-meshFailed:
		failed.Store(true)
		cancel(kernel.ErrMeshFailed)
	case <-ctx.Done():
	}
}
