// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/statefile"
	"ranet3.com/pkgs/ranet3/trust"
)

const gatewayDocument = `{"nodes":[{"endpoints":[],"name":"example/gateway"}]}`

func TestTrustAdminGeneratedSigner(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	admin, backup := t.TempDir(), t.TempDir()
	dir := filepath.Join(admin, "home")
	out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input)
	if err != nil {
		t.Fatalf("init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	key, err := trust.ParseAuthorityKey(strings.TrimSuffix(out, "\n"))
	if err != nil || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("init stdout %q is not one authority line: %v", out, err)
	}
	first := filepath.Join(dir, "snapshots", "1.cose")
	for _, want := range []string{
		"written " + first + " (",
		"admin state " + dir + "\n",
		"notice: back up " + filepath.Join(dir, "authority.key") + " once to offline storage",
		"notice: two copies on one disk guard against a torn or corrupt write in one copy, not against losing that disk, so keep " + backup + " on another device\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("init stderr %q lacks %q", stderr, want)
		}
	}
	for path, mode := range map[string]fs.FileMode{
		dir:                                 fs.ModeDir | 0700,
		filepath.Join(dir, "authority.key"): 0600,
		filepath.Join(dir, "authority.pub"): 0600,
		filepath.Join(dir, "admin.json"):    0600,
		first:                               0600,
	} {
		if info, err := os.Stat(path); err != nil || info.Mode() != mode {
			t.Fatalf("%s: %v, want mode %v", path, err, mode)
		}
	}
	record, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if want := fmt.Sprintf("{\"backup\":%q,\"out\":%q}\n", backup, filepath.Join(dir, "snapshots")); err != nil || string(record) != want {
		t.Fatalf("admin record %q, want %q: %v", record, want, err)
	}
	if _, err := trust.ReadSignedFile(first, []trust.AuthorityKey{key}); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	if err := os.WriteFile(input, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	// the admin state's own signer and recorded output directory serve sign
	out, stderr, err = runTrustCommand("trust", "sign", "--admin-dir", admin, "--mesh", "home", "--previous", first, input)
	second := filepath.Join(dir, "snapshots", "2.cose")
	if err != nil || out != "" || !strings.Contains(stderr, "written "+second+" (") {
		t.Fatalf("sign: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if verified, err := trust.ReadSignedFile(second, []trust.AuthorityKey{key}); err != nil || verified.Payload.Height != 2 {
		t.Fatalf("second snapshot: %+v, %v", verified, err)
	}
	for _, name := range []string{"journal", "head"} {
		primary, errPrimary := os.ReadFile(filepath.Join(dir, "publisher", name))
		copied, errBackup := os.ReadFile(filepath.Join(backup, name))
		if errPrimary != nil || errBackup != nil || !bytes.Equal(primary, copied) {
			t.Fatalf("%s copies differ: %v, %v", name, errPrimary, errBackup)
		}
	}
}

func TestTrustAdminExternalSigner(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	dir := filepath.Join(paths[1], paths[3])
	first := filepath.Join(t.TempDir(), "first.cose")
	if out, stderr, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", first, input); err != nil || out != public+"\n" {
		t.Fatalf("init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "authority.key")); !os.IsNotExist(err) {
		t.Fatalf("init copied the external signer: %v", err)
	}
	if list, err := os.ReadFile(filepath.Join(dir, "authority.pub")); err != nil || string(list) != public+"\n" {
		t.Fatalf("authority list %q: %v", list, err)
	}
	second := filepath.Join(t.TempDir(), "second.cose")
	out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--previous", first, "--out", second, input)
	if err == nil || out != "" || stderr != dir+" keeps its signer outside the admin state: supply --key\n" {
		t.Fatalf("signed without the external key: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", second, input); err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\n") {
		t.Fatalf("sign with the external key: stdout %q, stderr %q, error %v", out, stderr, err)
	}
}

func TestTrustAdminRepeatInit(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	admin, backup := t.TempDir(), t.TempDir()
	request := func(extra ...string) []string {
		return append(append([]string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup}, extra...), input)
	}
	authority, _, err := runTrustCommand(request()...)
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(admin, "home", "snapshots", "1.cose")
	signed, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if out, stderr, err := runTrustCommand(request()...); err != nil || out != authority {
		t.Fatalf("identical init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	elsewhere := filepath.Join(t.TempDir(), "copy.cose")
	if _, stderr, err := runTrustCommand(request("--out", elsewhere)...); err != nil {
		t.Fatalf("identical init to another output: %s %v", stderr, err)
	}
	for _, path := range []string{first, elsewhere} {
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, signed) {
			t.Fatalf("%s holds other bytes than the recorded snapshot: %v", path, err)
		}
	}
	other := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(other, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	moved := t.TempDir()
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"other document", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, other}, "publisher: expected parent differs from head 1 "},
		{"other backup", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", moved, input}, "admin state exists with backup " + backup + "\n"},
		{"other type", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "p256", "--backup", backup, input}, "admin state exists with signer type ed25519\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, stderr, err := runTrustCommand(test.args...)
			if err == nil || out != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("stdout %q, stderr %q, error %v", out, stderr, err)
			}
			if _, err := os.Lstat(filepath.Join(admin, "home", "snapshots", "2.cose")); !os.IsNotExist(err) {
				t.Fatalf("refused init issued a height: %v", err)
			}
		})
	}
}

// init refuses what it can tell ahead before it creates the admin state, and leaves another mesh's publisher copy as it was
func TestTrustAdminInitRefusesBeforeItCreates(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	admin, taken := t.TempDir(), t.TempDir()
	if _, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "first", "--key", keyPath, "--backup", taken, input); err != nil {
		t.Fatalf("init of the first mesh: %s %v", stderr, err)
	}
	copies := map[string][]byte{}
	for _, name := range []string{"journal", "head"} {
		raw, err := os.ReadFile(filepath.Join(taken, name))
		if err != nil {
			t.Fatal(err)
		}
		copies[name] = raw
	}
	// inits that stopped behind their own empty journal and in its first record sort behind the mesh that then took their backup
	for name, size := range map[string]int{"stopped": 0, "torn": 9} {
		if err := os.MkdirAll(filepath.Join(admin, name, "publisher"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(admin, name, "publisher", "journal"), copies["journal"][:size], 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(taken, link); err != nil {
		t.Fatal(err)
	}
	holding := func(name string, raw []byte) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const record = 41
	journal, head := copies["journal"], copies["head"]
	headAlone, journalAlone := holding("head", head), holding("journal", journal)
	shorter, longer := holding("journal", journal[:record]), holding("journal", append(bytes.Clone(journal), journal[:record]...))
	tornJournal, tornHead := holding("journal", journal[:9]), holding("head", head[:len(head)/2])
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, "journal"), 0700); err != nil {
		t.Fatal(err)
	}
	ofFirst := func(backup string) string {
		return "--backup " + backup + ": already holds the publisher copy of mesh first, so mesh %s needs a directory of its own\n"
	}
	ofNone := func(backup string) string {
		return "--backup " + backup + ": already holds a publisher copy that matches no mesh read in " + admin + ", so mesh %s needs a directory of its own\n"
	}
	empty, delivered := holding("journal", nil), holding("1.cose", nil)
	enrolling := filepath.Join(t.TempDir(), "enrolling.json")
	if err := os.WriteFile(enrolling, []byte(`{"nodes":[{"endpoints":[],"key":"`+public+`","name":"example/gateway"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	overlap := enrolling + ": trust: authority key also belongs to node \"example/gateway\"\n"
	for i, test := range []struct {
		name string
		args []string
		want string
	}{
		{"backup of another mesh", []string{"--key", keyPath, "--backup", taken, input}, ofFirst(taken)},
		{"backup of another mesh through a link", []string{"--key", keyPath, "--backup", link, input}, ofFirst(link)},
		{"first copy of another mesh", []string{"--key", keyPath, "--backup", filepath.Join(admin, "first", "publisher"), input}, ofFirst(filepath.Join(admin, "first", "publisher"))},
		{"backup with a head alone", []string{"--key", keyPath, "--backup", headAlone, input}, ofFirst(headAlone)},
		{"backup with a journal alone", []string{"--key", keyPath, "--backup", journalAlone, input}, ofFirst(journalAlone)},
		{"backup with a shorter journal", []string{"--key", keyPath, "--backup", shorter, input}, ofFirst(shorter)},
		{"backup with a longer journal", []string{"--key", keyPath, "--backup", longer, input}, ofFirst(longer)},
		{"backup with a torn first record", []string{"--key", keyPath, "--backup", tornJournal, input}, ofNone(tornJournal)},
		{"backup with a torn head", []string{"--key", keyPath, "--backup", tornHead, input}, ofNone(tornHead)},
		{"backup with an empty journal", []string{"--key", keyPath, "--backup", empty, input}, ofNone(empty)},
		{"backup with an unreadable journal", []string{"--key", keyPath, "--backup", unreadable, input},
			"--backup " + unreadable + ": read journal: publisher: state is not a regular file\n"},
		{"output directory with a first snapshot", []string{"--key", keyPath, "--backup", t.TempDir(), "--out-dir", delivered, input},
			filepath.Join(delivered, "1.cose") + " exists, refusing to replace a mesh\n"},
		{"document enrolling the signer", []string{"--key", keyPath, "--backup", t.TempDir(), enrolling}, overlap},
		{"document enrolling another authority", []string{"--type", "ed25519", "--authority", public, "--backup", t.TempDir(), enrolling}, overlap},
	} {
		t.Run(test.name, func(t *testing.T) {
			mesh := fmt.Sprintf("next-%d", i)
			out, stderr, err := runTrustCommand(append([]string{"trust", "init", "--admin-dir", admin, "--mesh", mesh}, test.args...)...)
			if want := strings.Replace(test.want, "%s", mesh, 1); err == nil || out != "" || stderr != want {
				t.Errorf("stdout %q, stderr %q, error %v, want %q", out, stderr, err, want)
			}
			if _, err := os.Lstat(filepath.Join(admin, mesh)); !os.IsNotExist(err) {
				t.Errorf("a refused init left an admin state: %v", err)
			}
			for name, raw := range copies {
				if kept, err := os.ReadFile(filepath.Join(taken, name)); err != nil || !bytes.Equal(kept, raw) {
					t.Errorf("the first mesh's %s changed: %v", name, err)
				}
			}
		})
	}
}

func TestTrustAdminInitInterrupted(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	// the writes init makes through its writer, in order
	writes := []string{"authority.key", "authority.pub", "admin.json", "1.cose"}
	for failed, name := range writes {
		t.Run(name, func(t *testing.T) {
			admin, backup := t.TempDir(), t.TempDir()
			args := []string{"--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input}
			fault := errors.New("interrupted")
			calls := 0
			publish := func(path string, raw []byte, mode fs.FileMode) error {
				if calls == len(writes) || filepath.Base(path) != writes[calls] {
					t.Fatalf("write %d is %s", calls, path)
				}
				calls++
				if calls == failed+1 {
					return fault
				}
				return statefile.PublishNew(path, raw, mode)
			}
			if _, stderr, err := runTrustWithPublisher("init", publish, args...); !errors.Is(err, fault) {
				t.Fatalf("interrupted init: %s %v", stderr, err)
			}
			first := filepath.Join(admin, "home", "snapshots", "1.cose")
			out, stderr, err := runTrustCommand(append([]string{"trust", "init"}, args...)...)
			if name != "1.cose" {
				// nothing was recorded, so the partial admin state stays refused
				if err == nil || out != "" {
					t.Fatalf("partial admin state accepted: stdout %q, stderr %q", out, stderr)
				}
				if _, err := os.Lstat(first); !os.IsNotExist(err) {
					t.Fatalf("partial admin state delivered a snapshot: %v", err)
				}
				return
			}
			// the first snapshot was recorded before its delivery failed
			head, headErr := os.ReadFile(filepath.Join(admin, "home", "publisher", "head"))
			delivered, deliveredErr := os.ReadFile(first)
			if err != nil || headErr != nil || deliveredErr != nil || !bytes.Equal(head, delivered) {
				t.Fatalf("repeated init: stderr %q, error %v, head %v, delivery %v", stderr, err, headErr, deliveredErr)
			}
		})
	}
}

// an init that stopped before its first record takes nothing from the mesh that uses its backup since, though the key and the
// document are the same
func TestTrustAdminStoppedInitTakesNoOtherMesh(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	admin, backup := t.TempDir(), t.TempDir()
	initMesh := func(mesh string) (string, string, error) {
		return runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", mesh, "--key", keyPath, "--backup", backup, input)
	}
	if _, stderr, err := initMesh("stopped"); err != nil {
		t.Fatalf("init: %s %v", stderr, err)
	}
	own, snapshot := filepath.Join(admin, "stopped", "publisher"), filepath.Join(admin, "stopped", "snapshots", "1.cose")
	first, err := os.ReadFile(filepath.Join(own, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(own, "head"), snapshot, filepath.Join(backup, "journal"), filepath.Join(backup, "head")} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if _, stderr, err := initMesh("home"); err != nil {
		t.Fatalf("init of the mesh that takes the backup: %s %v", stderr, err)
	}
	// init stopped between the journals of its two copies, or in the first record, whose first 9 bytes are the same in every mesh
	for _, size := range []int{0, 1, 9, 40} {
		if err := os.WriteFile(filepath.Join(own, "journal"), first[:size], 0600); err != nil {
			t.Fatal(err)
		}
		want := "publisher: issuance stopped, " + filepath.Join(own, "journal") + " holds no whole record\n"
		if out, stderr, err := initMesh("stopped"); err == nil || out != "" || stderr != want {
			t.Errorf("repeated init behind %d bytes: stdout %q, stderr %q, error %v", size, out, stderr, err)
		}
		if raw, err := os.ReadFile(filepath.Join(own, "journal")); err != nil || !bytes.Equal(raw, first[:size]) {
			t.Errorf("the journal of %d bytes became one of %d: %v", size, len(raw), err)
		}
		for _, path := range []string{filepath.Join(own, "head"), snapshot} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Errorf("the stopped mesh took %s from the other behind %d bytes: %v", path, size, err)
			}
		}
	}
	// what stands in the backup changes nothing: a journal no command can read, or none, as where init stopped before it made that one
	want, journal := "publisher: issuance stopped, "+filepath.Join(own, "journal")+" holds no whole record\n", filepath.Join(backup, "journal")
	for _, backed := range []struct {
		name   string
		change func() error
	}{
		{"a directory as the backup's journal", func() error { return errors.Join(os.Remove(journal), os.Mkdir(journal, 0700)) }},
		{"no journal in the backup", func() error { return errors.Join(os.Remove(journal), os.Remove(filepath.Join(backup, "head"))) }},
	} {
		if err := backed.change(); err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 40} {
			if err := os.WriteFile(filepath.Join(own, "journal"), first[:size], 0600); err != nil {
				t.Fatal(err)
			}
			if out, stderr, err := initMesh("stopped"); err == nil || out != "" || stderr != want {
				t.Errorf("repeated init behind %d bytes with %s: stdout %q, stderr %q, error %v", size, backed.name, out, stderr, err)
			}
		}
	}
}

// a mesh whose own journal was lost goes on from its backup by the steps of "Publisher state" on the trust page, in their order, and
// a node that holds the last delivered snapshot takes the next one
func TestTrustAdminRestoresItsOwnJournal(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	key, err := trust.ParseAuthorityKey(public)
	if err != nil {
		t.Fatal(err)
	}
	paths := publisherTestArgs(t)
	directory := t.TempDir()
	delivered := func(height int) string { return filepath.Join(directory, fmt.Sprintf("%d.cose", height)) }
	if _, stderr, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", delivered(1), input); err != nil {
		t.Fatalf("init: %s %v", stderr, err)
	}
	own, backup := publisherDirs(paths)[0], publisherDirs(paths)[1]
	read := func(dir, name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(dir, name string, raw []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// the height and the mesh of a signed file, or neither where it is not there or does not verify
	show := func(path string) (height int, mesh string) {
		_, stderr, err := runTrustCommand("trust", "show", "--mesh", "--authority", public, path)
		if err != nil {
			return 0, ""
		}
		if _, err := fmt.Sscanf(stderr, "height %d\n", &height); err != nil {
			t.Fatalf("trust show printed %q: %v", stderr, err)
		}
		_, mesh, _ = strings.Cut(stderr, "\nmesh ")
		return height, mesh
	}
	journals, heads := map[int][]byte{1: read(own, "journal")}, map[int][]byte{1: read(own, "head")}
	for height := 2; height <= 3; height++ {
		if _, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", delivered(height-1), "--out", delivered(height), input); err != nil {
			t.Fatalf("sign %d: %s %v", height, stderr, err)
		}
		journals[height], heads[height] = read(own, "journal"), read(own, "head")
	}
	for _, test := range []struct {
		name string
		// what is left of the head in the admin state, nil for no file
		own []byte
		// what the backup holds
		journal, head []byte
		last          int
		want          string
		row           trust.Row
	}{
		{"both files lost", nil, journals[3], heads[3], 3, "height 4\n", trust.D7},
		{"both files lost and a backup one height behind", nil, journals[2], heads[2], 3, "height 5\n", trust.D8},
		{"an empty head", []byte{}, journals[3], heads[3], 3, "height 4\n", trust.D7},
		{"the same head", heads[3], journals[3], heads[3], 3, "height 4\n", trust.D7},
		{"a head the backup was about to take", heads[3], journals[3][:len(journals[3])-journalRecordBytes], heads[2], 2, "height 3\n", trust.D7},
		{"an older head", heads[2], journals[3], heads[3], 3, "height 4\n", trust.D7},
		{"a head and a backup one height behind", heads[3], journals[2], heads[2], 3, "height 5\n", trust.D8},
	} {
		t.Run(test.name, func(t *testing.T) {
			write(own, "journal", nil)
			write(own, "head", test.own)
			if test.own == nil {
				if err := os.Remove(filepath.Join(own, "head")); err != nil {
					t.Fatal(err)
				}
			}
			write(backup, "journal", test.journal)
			write(backup, "head", test.head)
			output := filepath.Join(t.TempDir(), "next.cose")
			sign := func(args ...string) (string, error) {
				_, stderr, err := runTrustAtPublisher(paths, append([]string{"trust", "sign", "--key", keyPath, "--out", output, input}, args...)...)
				return stderr, err
			}
			parent := []string{"--previous", delivered(test.last)}
			if stderr, err := sign(parent...); err == nil || stderr != "publisher: issuance stopped, "+filepath.Join(own, "journal")+" holds no whole record\n" {
				t.Fatalf("sign over an empty journal: stderr %q, error %v", stderr, err)
			}

			last, mesh := show(delivered(test.last))
			copied, copiedMesh := show(filepath.Join(backup, "head"))
			left, _ := show(filepath.Join(own, "head"))
			if last != test.last || copied == 0 || copiedMesh != mesh {
				t.Fatalf("the backup is at height %d of mesh %q, the last delivered snapshot at %d of %q", copied, copiedMesh, last, mesh)
			}
			greatest := max(last, copied, left)
			write(own, "journal", read(backup, "journal"))
			const unverified, unmatched = "publisher: head does not verify: ", "publisher: head does not match issuance evidence\n"
			if left == 0 && test.own != nil {
				if stderr, err := sign(parent...); err == nil || !strings.HasPrefix(stderr, unverified) {
					t.Fatalf("sign over what is left of a head: stderr %q, error %v", stderr, err)
				}
			}
			copyHead := func() {
				write(own, "head", read(backup, "head"))
				if copied < greatest {
					parent = []string{"--previous", filepath.Join(backup, "head"), "--burn-through", fmt.Sprint(greatest)}
				}
			}
			if left == 0 {
				copyHead()
			}
			stderr, err := sign(parent...)
			if left != 0 && err != nil && stderr == unmatched {
				copyHead()
				stderr, err = sign(parent...)
			}
			if err != nil || !strings.HasPrefix(stderr, test.want) {
				t.Fatalf("sign after the restore: stderr %q, error %v, want %q", stderr, err, test.want)
			}
			held, heldErr := trust.ReadSignedFile(delivered(test.last), []trust.AuthorityKey{key})
			next, nextErr := trust.ReadSignedFile(output, []trust.AuthorityKey{key})
			if heldErr != nil || nextErr != nil {
				t.Fatal(heldErr, nextErr)
			}
			if row := trust.Order(trust.OrderInput{Held: &held, Offered: &next, HeldSignerEligible: true}); row != test.row {
				t.Errorf("a node at height %d decides %s on height %d, want %s", test.last, row, next.Payload.Height, test.row)
			}
		})
	}
}

func TestTrustAdminLostState(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	admin := paths[1]
	output := filepath.Join(t.TempDir(), "successor.cose")
	out, stderr, err := runTrustCommand("trust", "sign", "--admin-dir", admin, "--mesh", "lost", "--key", keyPath, "--previous", parent, "--out", output, input)
	if err == nil || out != "" || stderr != filepath.Join(admin, "lost")+": no admin state for this mesh\n" {
		t.Fatalf("signed without an admin state: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if entries, err := os.ReadDir(admin); err != nil || len(entries) != 1 {
		t.Fatalf("a refused sign created admin files: %v, %v", entries, err)
	}
	sign := []string{"trust", "sign", "--admin-dir", admin, "--mesh", "test", "--key", keyPath, "--previous", parent, "--out", output, input}
	// a lost copy stops issuance until it is restored
	for _, dir := range publisherDirs(paths) {
		journal := filepath.Join(dir, "journal")
		if err := os.Rename(journal, journal+".kept"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runTrustCommand(sign...); err == nil {
			t.Fatalf("issued with %s missing", journal)
		}
		if err := os.Rename(journal+".kept", journal); err != nil {
			t.Fatal(err)
		}
	}
	// a moved backup is named for one call, and an empty one stops issuance
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(paths[5], moved); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTrustCommand(sign...); err == nil {
		t.Fatal("issued with the recorded backup gone")
	}
	if _, _, err := runTrustCommand(append(sign, "--backup", t.TempDir())...); err == nil {
		t.Fatal("issued with an empty backup")
	}
	if _, stderr, err := runTrustCommand(append(sign, "--backup", moved)...); err != nil || !strings.HasPrefix(stderr, "height 2\n") {
		t.Fatalf("sign with the moved backup: %s %v", stderr, err)
	}
	if _, err := os.Lstat(filepath.Join(paths[5], "journal")); !os.IsNotExist(err) {
		t.Fatalf("sign recreated the recorded backup: %v", err)
	}
}

func TestTrustAdminStaleParentAndRestoredState(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	directory := t.TempDir()
	first := filepath.Join(directory, "first.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", first, input); err != nil {
		t.Fatal(err)
	}
	saved := map[string][]byte{}
	for _, dir := range publisherDirs(paths) {
		for _, name := range []string{"journal", "head"} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			saved[filepath.Join(dir, name)] = raw
		}
	}
	if err := os.WriteFile(input, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(directory, "second.cose")
	if _, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", second, input); err != nil {
		t.Fatalf("sign: %s %v", stderr, err)
	}
	// an edit made against height 1 does not land on height 2
	if err := os.WriteFile(input, []byte(`{"nodes":[{"endpoints":[],"name":"example/relay"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	third := filepath.Join(directory, "third.cose")
	out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", third, input)
	if err == nil || out != "" || !strings.Contains(stderr, "publisher: expected parent differs from head 2 ") {
		t.Fatalf("stale edit: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	// both copies restored to height 1, against the snapshot nodes hold
	for path, raw := range saved {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, stderr, err = runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", second, "--out", third, input)
	if err == nil || out != "" || !strings.Contains(stderr, "publisher: expected parent differs from head 1 ") {
		t.Fatalf("restored older state: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(third); !os.IsNotExist(err) {
		t.Fatalf("a refused sign delivered: %v", err)
	}
}

func TestTrustAdminDefaultRoot(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	state, home := t.TempDir(), t.TempDir()
	for _, test := range []struct {
		name, xdg, home, want string
	}{
		{"state home", state, home, filepath.Join(state, "ranet3", "trust", "home")},
		{"relative state home", "relative", home, filepath.Join(home, ".local", "state", "ranet3", "trust", "home")},
		{"neither", "", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", test.xdg)
			t.Setenv("HOME", test.home)
			output := filepath.Join(t.TempDir(), "first.cose")
			_, stderr, err := runTrustCommand("trust", "init", "--mesh", "home", "--type", "ed25519", "--backup", t.TempDir(), "--out", output, input)
			if test.want == "" {
				if err == nil || stderr != "no admin directory: supply --admin-dir or set XDG_STATE_HOME or HOME\n" {
					t.Fatalf("init without a home: stderr %q, error %v", stderr, err)
				}
				return
			}
			if err != nil || !strings.Contains(stderr, "admin state "+test.want+"\n") {
				t.Fatalf("init: stderr %q, error %v", stderr, err)
			}
			if info, err := os.Stat(test.want); err != nil || !info.IsDir() {
				t.Fatalf("admin state %s: %v", test.want, err)
			}
		})
	}
}

func TestTrustAdminRefusesDaemonStateAndOpenModes(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	for _, root := range []string{
		defaultStateDir,
		filepath.Join(defaultStateDir, "admin"),
		filepath.Join(defaultStateDir, "..", filepath.Base(defaultStateDir), "admin"),
	} {
		dir := filepath.Join(root, "home")
		_, before := os.Lstat(dir)
		out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", root, "--mesh", "home", "--type", "ed25519", "--backup", t.TempDir(), input)
		want := filepath.Clean(dir) + ": an admin state stays outside the daemon state directory " + defaultStateDir + "\n"
		if err == nil || out != "" || stderr != want {
			t.Fatalf("init under %s: stdout %q, stderr %q, error %v", root, out, stderr, err)
		}
		if _, after := os.Lstat(dir); os.IsNotExist(before) && !os.IsNotExist(after) {
			t.Fatalf("a refused init created %s", dir)
		}
	}
	if within(defaultStateDir+"-admin", defaultStateDir) || !within(defaultStateDir, defaultStateDir) {
		t.Fatal("within reads a sibling name as inside or the directory itself as outside")
	}
	admin, backup := t.TempDir(), t.TempDir()
	dir := filepath.Join(admin, "home")
	if _, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input); err != nil {
		t.Fatalf("init: %s %v", stderr, err)
	}
	first := filepath.Join(dir, "snapshots", "1.cose")
	sign := []string{"trust", "sign", "--admin-dir", admin, "--mesh", "home", "--previous", first, "--out", filepath.Join(t.TempDir(), "next.cose"), input}
	for _, test := range []struct {
		path string
		mode fs.FileMode
		want string
	}{
		{dir, 0750, dir + ": admin state is open to group or other, make it mode 0700\n"},
		{filepath.Join(dir, "authority.key"), 0640, filepath.Join(dir, "authority.key") + ": signer is open to group or other, make it mode 0600\n"},
	} {
		info, err := os.Stat(test.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(test.path, test.mode); err != nil {
			t.Fatal(err)
		}
		out, stderr, err := runTrustCommand(sign...)
		if err == nil || out != "" || stderr != test.want {
			t.Fatalf("signed with %s at %o: stdout %q, stderr %q, error %v", test.path, test.mode, out, stderr, err)
		}
		if err := os.Chmod(test.path, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	if _, stderr, err := runTrustCommand(sign...); err != nil {
		t.Fatalf("sign after the modes were restored: %s %v", stderr, err)
	}
}

// an admin state inside the daemon state is refused through a link as well,
// where init would write its signer and publisher state through the link. A
// link to / reaches the daemon state's parent on every host, whether the state
// exists or not
func TestTrustAdminRefusesDaemonStateThroughALink(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	top := filepath.Join(t.TempDir(), "top")
	if err := os.Symlink(string(filepath.Separator), top); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(top, defaultStateDir)
	dir := filepath.Join(root, "home")
	_, before := os.Lstat(dir)
	out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", root, "--mesh", "home", "--type", "ed25519", "--backup", t.TempDir(), input)
	if want := dir + ": an admin state stays outside the daemon state directory " + defaultStateDir + "\n"; err == nil || out != "" || stderr != want {
		t.Fatalf("init under %s: stdout %q, stderr %q, error %v", root, out, stderr, err)
	}
	if _, after := os.Lstat(dir); os.IsNotExist(before) && !os.IsNotExist(after) {
		t.Fatalf("a refused init created %s", dir)
	}
}

// inside follows a link to the state itself and a link to a directory above
// it, through a part of the path that does not exist yet, and a state not made
// yet is reached through a link to its parent
func TestTrustAdminInsideFollowsLinks(t *testing.T) {
	base := t.TempDir()
	state, alias, up := filepath.Join(base, "state"), filepath.Join(base, "alias"), filepath.Join(base, "up")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(state, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, up); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, parent string
		inside       bool
	}{
		{alias, state, true},
		{filepath.Join(alias, "home"), state, true},
		{filepath.Join(alias, "admin", "home"), state, true},
		{filepath.Join(up, "state", "home"), state, true},
		{filepath.Join(up, "later", "home"), filepath.Join(base, "later"), true},
		{filepath.Join(up, "state-admin", "home"), state, false},
		{filepath.Join(up, "home"), state, false},
	} {
		if got := inside(test.path, test.parent); got != test.inside {
			t.Errorf("inside(%s, %s) = %v, want %v", test.path, test.parent, got, test.inside)
		}
	}
}
