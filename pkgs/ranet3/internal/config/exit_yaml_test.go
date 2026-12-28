// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func decodeExitYAML(body string, file any) error {
	_, err := exitYAMLStage(body, file)
	return err
}

func exitYAMLStage(body string, file any) (string, error) {
	decoder := yaml.NewDecoder(strings.NewReader(body))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		return "decode", err
	}
	for {
		var trailing yaml.Node
		switch err := decoder.Decode(&trailing); {
		case errors.Is(err, io.EOF):
			var document yaml.Node
			if err := yaml.Unmarshal([]byte(body), &document); err != nil {
				return "parse", err
			}
			if err := fillBlocks(document.Content[0], reflect.ValueOf(file).Elem(), ""); err != nil {
				return "walk", err
			}
			return "pass", nil
		case err != nil:
			return "trailing", err
		case !emptyDocument(&trailing):
			return "trailing", errors.New("a second document follows the first")
		}
	}
}

func TestExitYAML(t *testing.T) {
	decode := decodeExitYAML
	addr := func(suffix byte) schema.Addr {
		return schema.AddrFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix}))
	}
	var c Config
	c.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(2))
	c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0).Addr, 122)}}
	c.Cap.Segment = &srv6.Segments{
		Source: addr(6),
		Local:  []srv6.Segment{{SID: addr(3), Behavior: srv6.BehaviorEnd}},
	}
	first, last := addr(2).Addr, addr(1).Addr
	paths := fmt.Sprintf(`paths:
  "Main.one": [%q, %q]
  "main.one": [%q]
  "null": [%q]
`, first, last, last, first)
	json := fmt.Sprintf(`{"paths":{"Main.one":[%q,%q],"main.one":[%q],"null":[%q]},"default":"Main.one"}`, first, last, last, first)
	wantPaths := map[string][]schema.Addr{
		"Main.one": {schema.AddrFrom(first), schema.AddrFrom(last)},
		"main.one": {schema.AddrFrom(last)},
		"null":     {schema.AddrFrom(first)},
	}
	for _, tt := range []struct {
		name    string
		body    string
		def     *string
		nameErr string
	}{
		{"YAML", paths + `default: "Main.one"`, new("Main.one"), ""},
		{"JSON", json, new("Main.one"), ""},
		{"absent default", paths, nil, ""},
		{"quoted null default", paths + `default: "null"`, new("null"), ""},
		{"empty default", paths + `default: ""`, new(""), `default ""`},
		{"wrong name case", paths + `default: "MAIN.one"`, new("MAIN.one"), "undefined path"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var file exitchoice.File
			if err := decode(tt.body, &file); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(file.Paths, wantPaths) {
				t.Fatalf("paths = %v, want %v", file.Paths, wantPaths)
			}
			if (file.Default == nil) != (tt.def == nil) {
				t.Fatalf("default is nil = %t, want %t", file.Default == nil, tt.def == nil)
			}
			if tt.def != nil && *file.Default != *tt.def {
				t.Fatalf("default = %q, want %q", *file.Default, *tt.def)
			}
			err := exitchoice.CheckNames(file.Paths, file.Default)
			if tt.nameErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.nameErr) {
				t.Errorf("CheckNames returned %v, want error containing %q", err, tt.nameErr)
			}
			if file.Fallback != nil {
				t.Errorf("omitted fallback = %q, want nil", *file.Fallback)
			}
			err = c.checkExitFile(&file)
			if tt.nameErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.nameErr) {
				t.Errorf("checkExitFile returned %v, want error containing %q", err, tt.nameErr)
			}
		})
	}

	for _, tt := range []struct {
		name string
		body string
		want string
	}{
		{"second document", paths + "---\n---\ndefault: auto\n", "second document"},
		{"wrong paths case", "Paths: {}", "field Paths not found"},
		{"wrong default case", "Default: auto", "field Default not found"},
		{"JSON wrong case", `{"Default":"auto"}`, "field Default not found"},
		{"scalar paths", "paths: Main", "cannot unmarshal !!str"},
		{"list default", "default: [auto]", "cannot unmarshal !!seq"},
		{"default without a value", paths + "default:", "line 5: default is null"},
		{"null default", paths + "default: null", "line 5: default is null"},
		{"tilde default", "default: ~", "line 1: default is null"},
		{"JSON null default", `{"default":null}`, "line 1: default is null"},
		{"null SID", fmt.Sprintf(`paths: {Main: [%q, null, %q]}`, first, last), "entry is null"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var file exitchoice.File
			if err := decode(tt.body, &file); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("decode returned %v, want error containing %q", err, tt.want)
			}
		})
	}

	type wrapper struct {
		Default *string
		Exit    *exitchoice.File
	}
	t.Run("null outside exit default", func(t *testing.T) {
		var file wrapper
		if err := decode(`default: null
exit:
  paths:
    default: null
    cap.exit.default: null
    fallback: null
    cap.exit.fallback: null`, &file); err != nil {
			t.Fatal(err)
		}
		if file.Default != nil {
			t.Errorf("default = %q, want nil", *file.Default)
		}
		if file.Exit == nil {
			t.Fatal("missing exit block")
		}
		want := map[string][]schema.Addr{
			"default": nil, "cap.exit.default": nil,
			"fallback": nil, "cap.exit.fallback": nil,
		}
		if !reflect.DeepEqual(file.Exit.Paths, want) {
			t.Errorf("paths = %v, want %v", file.Exit.Paths, want)
		}
		const wantErr = `cap.exit: path "default": reserved name`
		if err := c.checkExitFile(file.Exit); err == nil || err.Error() != wantErr {
			t.Errorf("checkExitFile returned %v, want %q", err, wantErr)
		}
	})

	t.Run("null path", func(t *testing.T) {
		var file exitchoice.File
		if err := decode("paths: {spare: null}", &file); err != nil {
			t.Fatal(err)
		}
		const want = `cap.exit.paths["spare"]: srv6: a segment list needs at least one segment`
		if err := c.checkExitFile(&file); err == nil || err.Error() != want {
			t.Errorf("checkExitFile returned %v, want %q", err, want)
		}
	})

	t.Run("alias to null", func(t *testing.T) {
		var file wrapper
		err := decode("{default: &unset null, exit: {default: *unset}}", &file)
		const want = "line 1: exit.default is null"
		if err == nil || err.Error() != want {
			t.Errorf("decode returned %v, want %q", err, want)
		}
	})

	t.Run("nested null default", func(t *testing.T) {
		var file struct{ Cap wrapper }
		err := decode("cap:\n  exit:\n    default: null", &file)
		const want = "line 3: cap.exit.default is null"
		if err == nil || err.Error() != want {
			t.Errorf("decode returned %v, want %q", err, want)
		}
	})

	t.Run("omit zero fields", func(t *testing.T) {
		body, err := yaml.Marshal(exitchoice.File{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(body)) != "{}" {
			t.Errorf("encoded zero file as %q, want an empty mapping", body)
		}
	})

	t.Run("null path name", func(t *testing.T) {
		var file exitchoice.File
		err := decode(fmt.Sprintf(`default: auto
paths:
  null: [%q]`, first), &file)
		const want = "line 3: paths has a null name"
		if err == nil || err.Error() != want {
			t.Errorf("decode returned %v, want %q", err, want)
		}
	})

	nested := fmt.Sprintf(`cap:
  exit:
    default: auto
    paths:
      null: [%q]
      Main: [%q]`, first, last)
	t.Run("null name in unrelated paths", func(t *testing.T) {
		type other exitchoice.File
		var file struct{ Cap struct{ Exit other } }
		if err := decode(nested, &file); err != nil {
			t.Fatal(err)
		}
		want := map[string][]schema.Addr{"Main": {schema.AddrFrom(last)}}
		if !reflect.DeepEqual(file.Cap.Exit.Paths, want) {
			t.Errorf("paths = %v, want %v", file.Cap.Exit.Paths, want)
		}
	})

	const mergePaths = `cap:
  default: &m !!merge '<<'
  exit:
    paths:`
	const mergeAlias = mergePaths + "\n      *m : []"
	t.Run("merge alias in unrelated paths", func(t *testing.T) {
		type other exitchoice.File
		var file struct {
			Cap struct {
				Default *string
				Exit    other
			}
		}
		if err := decode(mergeAlias, &file); err != nil {
			t.Fatal(err)
		}
		want := map[string][]schema.Addr{"<<": {}}
		if !reflect.DeepEqual(file.Cap.Exit.Paths, want) {
			t.Errorf("paths = %v, want %v", file.Cap.Exit.Paths, want)
		}
	})

	for _, tt := range []struct {
		name    string
		body    string
		want    string
		wantErr string
	}{
		{"quoted merge spelling", "paths:\n  '<<': []", "<<", `cap.exit: path "<<": invalid character in name`},
		{"alias to quoted merge spelling", "default: &m '<<'\npaths:\n  *m : []", "<<", `cap.exit: path "<<": invalid character in name`},
		{"plain Main", "paths:\n  Main: []", "Main", `cap.exit.paths["Main"]: srv6: a segment list needs at least one segment`},
		{"alias to plain Main", "default: &m Main\npaths:\n  *m : []", "Main", `cap.exit.paths["Main"]: srv6: a segment list needs at least one segment`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var file exitchoice.File
			if err := decode(tt.body, &file); err != nil {
				t.Fatal(err)
			}
			want := map[string][]schema.Addr{tt.want: {}}
			if !reflect.DeepEqual(file.Paths, want) {
				t.Errorf("paths = %v, want %v", file.Paths, want)
			}
			if err := c.checkExitFile(&file); err == nil || err.Error() != tt.wantErr {
				t.Errorf("checkExitFile returned %v, want %q", err, tt.wantErr)
			}
		})
	}

	const mergeErr = "a merge key is refused, since toml and json have no spelling for one"
	for _, tt := range []struct {
		name string
		body string
		want string
	}{
		{"nested null path name", nested, "line 5: cap.exit.paths has a null name"},
		{"alias to null path name", fmt.Sprintf(`cap:
  default: &unset null
  exit:
    default: auto
    paths:
      *unset : [%q]`, first), "line 6: cap.exit.paths has a null name"},
		{"alias to paths with null name", fmt.Sprintf(`paths: &routes
  null: [%q]
cap:
  exit:
    default: auto
    paths: *routes`, first), "line 2: cap.exit.paths has a null name"},
		{"null default before null path name", fmt.Sprintf(`cap:
  exit:
    default: null
    paths:
      null: [%q]`, first), "line 3: cap.exit.default is null"},
		{"merge before null path name", fmt.Sprintf(`cap:
  exit:
    default: auto
    paths:
      <<: {}
      null: [%q]`, first), "line 5: " + mergeErr},
		{"merge after null path name", fmt.Sprintf(`cap:
  exit:
    default: auto
    paths:
      null: [%q]
      <<: {}`, first), "line 6: " + mergeErr},
		{"merge alias", mergeAlias, "line 5: " + mergeErr},
		{"merge alias after null path name", mergePaths + "\n      null: []\n      *m : []", "line 6: " + mergeErr},
		{"merge alias after repeated path name", mergePaths + `
      A: []
      !!binary QQ==: []
      *m : []`, "line 7: " + mergeErr},
		{"merge alias before direct merge", mergeAlias + "\n      <<: {}", "line 5: " + mergeErr},
		{"null default before merge alias", `cap:
  default: &m !!merge '<<'
  exit:
    default: null
    paths:
      *m : []`, "line 4: cap.exit.default is null"},
		{"merge tag on Main", `cap:
  exit:
    paths:
      !!merge Main: []`, "line 4: " + mergeErr},
		{"alias to merge tag on Main", `cap:
  default: &m !!merge Main
  exit:
    paths:
      *m : []`, "line 5: " + mergeErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var file struct {
				Paths map[string][]schema.Addr
				Cap   wrapper
			}
			if err := decode(tt.body, &file); err == nil || err.Error() != tt.want {
				t.Errorf("decode returned %v, want %q", err, tt.want)
			}
		})
	}

	t.Run("repeated path name after empty value", func(t *testing.T) {
		var file exitchoice.File
		err := decode(fmt.Sprintf(`paths:
  A:
  !!binary QQ==: [%q]`, last), &file)
		const want = `line 3: paths repeats name "A"`
		if err == nil || err.Error() != want {
			t.Errorf("decode returned %v, want %q", err, want)
		}
	})

	t.Run("distinct decoded path names", func(t *testing.T) {
		var file exitchoice.File
		if err := decode(fmt.Sprintf(`default: &name a
paths:
  !!binary QQ==: [%q]
  *name : [%q]`, first, last), &file); err != nil {
			t.Fatal(err)
		}
		want := map[string][]schema.Addr{
			"A": {schema.AddrFrom(first)},
			"a": {schema.AddrFrom(last)},
		}
		if !reflect.DeepEqual(file.Paths, want) {
			t.Errorf("paths = %v, want %v", file.Paths, want)
		}
		if err := c.checkExitFile(&file); err != nil {
			t.Fatal(err)
		}
	})

	repeated := fmt.Sprintf(`cap:
  exit:
    paths:
      A: [%q]
      !!binary QQ==: [%q]`, first, last)
	t.Run("repeated name in unrelated paths", func(t *testing.T) {
		type other exitchoice.File
		var file struct{ Cap struct{ Exit other } }
		if err := decode(repeated, &file); err != nil {
			t.Fatal(err)
		}
		want := map[string][]schema.Addr{"A": {schema.AddrFrom(last)}}
		if !reflect.DeepEqual(file.Cap.Exit.Paths, want) {
			t.Errorf("paths = %v, want %v", file.Cap.Exit.Paths, want)
		}
	})

	const repeatErr = `line 5: cap.exit.paths repeats name "A"`
	for _, tt := range []struct {
		name string
		body string
		want string
	}{
		{"binary path name after plain name", repeated, repeatErr},
		{"plain path name after binary name", fmt.Sprintf(`cap:
  exit:
    paths:
      !!binary QQ==: [%q]
      A: [%q]`, first, last), repeatErr},
		{"repeated path name after empty list", fmt.Sprintf(`cap:
  exit:
    paths:
      A: []
      !!binary QQ==: [%q]`, last), repeatErr},
		{"alias to paths with repeated name", fmt.Sprintf(`paths: &routes
  A: [%q]
  !!binary QQ==: [%q]
cap:
  exit:
    paths: *routes`, first, last), `line 3: cap.exit.paths repeats name "A"`},
		{"alias repeats path name", fmt.Sprintf(`cap:
  exit:
    default: &name Main
    paths:
      Main: [%q]
      *name : [%q]`, first, last), `line 6: cap.exit.paths repeats name "Main"`},
		{"null default before repeated path name", fmt.Sprintf(`cap:
  exit:
    default: null
    paths:
      A: [%q]
      !!binary QQ==: [%q]`, first, last), "line 3: cap.exit.default is null"},
		{"null name after repeated path name", repeated + "\n      null: []", "line 6: cap.exit.paths has a null name"},
		{"merge after repeated and null path names", repeated + "\n      null: []\n      <<: {}", "line 7: " + mergeErr},
		{"first repeated path name takes precedence over null entry", fmt.Sprintf(`cap:
  exit:
    paths:
      A: [null]
      !!binary QQ==: [%q]
      B: [%q]
      !!binary Qg==: [%q]`, last, first, last), repeatErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var file struct {
				Paths map[string][]schema.Addr
				Cap   wrapper
			}
			if err := decode(tt.body, &file); err == nil || err.Error() != tt.want {
				t.Errorf("decode returned %v, want %q", err, tt.want)
			}
		})
	}

	type envelope struct {
		Cap struct {
			Default *string
			Anchor  *string
			Keys    *[]string
			Exit    exitchoice.File
		}
	}
	const (
		bare       = false
		inCap      = true
		capExit    = "cap:\n  exit:\n    "
		next       = "\n    "
		nullAnchor = "cap:\n  anchor: &n null\n  exit:\n    "
		native     = "yaml: unmarshal errors:\n  "
	)
	read := func(body string, nested bool) (exitchoice.File, string, error) {
		var doc envelope
		var target any = &doc.Cap.Exit
		if nested {
			target = &doc
		}
		stage, err := exitYAMLStage(body, target)
		return doc.Cap.Exit, stage, err
	}
	reject := func(t *testing.T, nested bool, body, stage, want string) {
		t.Helper()
		_, got, err := read(body, nested)
		if got != stage || err == nil || err.Error() != want {
			t.Errorf("%q at %s returned %v, want %s error %q", body, got, err, stage, want)
		}
	}
	check := func(t *testing.T, nested bool, body string, want exitchoice.File, wantErr string) {
		t.Helper()
		file, stage, err := read(body, nested)
		if stage != "pass" || err != nil {
			t.Fatalf("%q at %s returned %v", body, stage, err)
		}
		if !reflect.DeepEqual(file, want) {
			t.Fatalf("%q decoded as %#v, want %#v", body, file, want)
		}
		err = c.checkExitFile(&file)
		if wantErr == "" {
			if err != nil {
				t.Errorf("checkExitFile for %q returned %v", body, err)
			}
		} else if err == nil || err.Error() != wantErr {
			t.Errorf("checkExitFile for %q returned %v, want %q", body, err, wantErr)
		}
	}

	duplicate := func(key string, first, second int) string {
		return fmt.Sprintf(native+"line %d: mapping key %q already defined at line %d", second, key, first)
	}
	alreadySet := func(key string, line int) string {
		return fmt.Sprintf(native+"line %d: field %s already set in type exitchoice.File", line, key)
	}
	for _, tt := range []struct {
		key, binary, a, b string
	}{
		{"default", "ZGVmYXVsdA==", `"auto"`, `"Main"`},
		{"paths", "cGF0aHM=", `{"A":[]}`, `{"B":[]}`},
		{"fallback", "ZmFsbGJhY2s=", `"none"`, `"uplink"`},
		{"forward", "Zm9yd2FyZA==", `["A"]`, `["B"]`},
		{"inbound", "aW5ib3VuZA==", `["A"]`, `["B"]`},
		{"lan", "bGFu", `["2001:db8:2::/64"]`, `["192.0.2.128/25"]`},
	} {
		t.Run("repeated "+tt.key, func(t *testing.T) {
			plain := tt.key + ": " + tt.a
			reject(t, inCap, capExit+plain+next+tt.key+": "+tt.b, "decode", duplicate(tt.key, 3, 4))
			body := fmt.Sprintf(`{%q:%s,%q:%s}`, tt.key, tt.a, tt.key, tt.b)
			reject(t, bare, body, "decode", duplicate(tt.key, 1, 1))

			anchor := "default: &k " + tt.key + "\n"
			for _, alt := range []struct {
				nestedStart, bareStart, field string
				line                          int
			}{
				{capExit, "", "!!binary " + tt.binary + ": " + tt.b, 4},
				{"cap:\n  " + anchor + "  exit:\n    ", anchor, "*k : " + tt.b, 5},
			} {
				for _, pair := range [][2]string{{plain, alt.field}, {alt.field, plain}} {
					reject(t, inCap, alt.nestedStart+pair[0]+next+pair[1], "decode", alreadySet(tt.key, alt.line))
					if tt.key != "default" && tt.key != "paths" {
						reject(t, bare, alt.bareStart+pair[0]+"\n"+pair[1], "decode", alreadySet(tt.key, alt.line-2))
					}
				}
			}
		})
	}

	const (
		pathsAnchor = "cap:\n  default: &k paths\n  exit:\n    "
		nullDefault = capExit + "default: null" + next
		binaryPaths = "!!binary cGF0aHM=: {B: []}"
		binaryDef   = "!!binary ZGVmYXVsdA==: "
		binaryFwd   = "!!binary Zm9yd2FyZA==: "
		binaryFall  = "!!binary ZmFsbGJhY2s=: "
		repeatPaths = "paths:\n      A: []\n      !!binary QQ==: []"
	)
	for _, tt := range []struct {
		name, body, stage, want string
	}{
		{"null fallback before binary", capExit + "fallback: null" + next + binaryFall + "none", "decode", alreadySet("fallback", 4)},
		{"null default before binary", nullDefault + binaryDef + "auto", "decode", alreadySet("default", 4)},
		{"null paths before alias", pathsAnchor + "paths: null" + next + "*k : {A: []}", "decode", alreadySet("paths", 5)},
		{"null default before repeated paths", nullDefault + "paths: {A: []}" + next + "paths: {B: []}", "decode", duplicate("paths", 4, 5)},
		{"null default before binary paths", nullDefault + "paths: {A: []}" + next + binaryPaths, "decode", alreadySet("paths", 5)},
		{"null item before binary", nullAnchor + "forward: [*n]" + next + binaryFwd + "[B]", "decode", alreadySet("forward", 5)},
		{"null item in binary", nullAnchor + "forward: [A]" + next + binaryFwd + "[*n]", "decode", alreadySet("forward", 5)},
		{"repeated null default", capExit + "default: auto" + next + binaryDef + "null", "decode", alreadySet("default", 4)},
		{"repeated list default", capExit + "default: auto" + next + binaryDef + "[Main]", "decode", alreadySet("default", 4)},
		{"repeated scalar paths", pathsAnchor + "paths: {A: []}" + next + "*k : Main", "decode", alreadySet("paths", 5)},
		{"repeated scalar forward", capExit + "forward: [A]" + next + binaryFwd + "7", "decode", alreadySet("forward", 4)},
		{"binary null default", capExit + binaryDef + "null", "walk", "line 3: cap.exit.default is null"},
		{"binary list default", capExit + binaryDef + "[Main]", "decode", native + "line 3: cannot unmarshal !!seq into string"},
		{"alias scalar paths", pathsAnchor + "*k : Main", "decode", native + "line 4: cannot unmarshal !!str `Main` into map[string][]schema.Addr"},
		{"binary scalar forward", capExit + binaryFwd + "7", "decode", native + "line 3: cannot unmarshal !!int `7` into []string"},
		{"null paths", capExit + "paths: null", "walk", "line 3: cap.exit.paths is null"},
		{"binary null item", nullAnchor + binaryFwd + "[*n]", "walk", "line 4: a cap.exit.forward entry is null"},
		{"second document before walk", capExit + "fallback: null\n---\n---\ncap: {}", "trailing", "a second document follows the first"},
		{"direct merge", capExit + "<<: {fallback: none}", "walk", "line 3: " + mergeErr},
		{"merge alias before null default", "cap:\n  default: &k !!merge 'default'\n  exit:\n    *k : null" + next + "paths: {}", "walk", "line 4: " + mergeErr},
		{"merge alias before null paths", "cap:\n  default: &k !!merge 'paths'\n  exit:\n    *k : null", "walk", "line 4: " + mergeErr},
		{"null fallback before merge alias", "cap:\n  default: &k !!merge 'default'\n  exit:\n    fallback: null" + next + "*k : auto", "walk", "line 4: cap.exit.fallback is null"},
		{"wrong shape before merge alias walk", "cap:\n  default: &k !!merge 'default'\n  exit:\n    *k : [Main]", "decode", native + "line 4: cannot unmarshal !!seq into string"},
		{"merge alias before null fallback", "cap:\n  default: &k !!merge 'fallback'\n  exit:\n    *k : null", "walk", "line 4: " + mergeErr},
		{"null fallback before repeated name", capExit + "fallback: null" + next + repeatPaths, "walk", "line 3: cap.exit.fallback is null"},
		{"repeated name before null fallback", capExit + repeatPaths + next + "fallback: null", "walk", repeatErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reject(t, inCap, tt.body, tt.stage, tt.want)
		})
	}

	for _, tt := range []struct{ key, value string }{
		{"route", "[]"}, {"Paths", "{}"}, {"Default", `"auto"`}, {"Fallback", `"none"`},
		{"Forward", "[]"}, {"Inbound", "[]"}, {"Lan", "[]"}, {"LAN", "[]"},
	} {
		t.Run("unknown "+tt.key, func(t *testing.T) {
			want := native + "line 1: field " + tt.key + " not found in type exitchoice.File"
			reject(t, bare, tt.key+": "+tt.value, "decode", want)
			reject(t, bare, fmt.Sprintf(`{%q:%s}`, tt.key, tt.value), "decode", want)
		})
	}
	for _, tt := range []struct {
		key, value, problem string
	}{
		{"default", `["Main"]`, "!!seq into string"},
		{"paths", `"Main"`, "!!str `Main` into map[string][]schema.Addr"},
		{"fallback", `["none"]`, "!!seq into string"},
		{"forward", "7", "!!int `7` into []string"},
		{"inbound", "7", "!!int `7` into []string"},
		{"lan", "7", "!!int `7` into []schema.Prefix"},
	} {
		t.Run("wrong shape "+tt.key, func(t *testing.T) {
			want := native + "line 1: cannot unmarshal " + tt.problem
			reject(t, bare, tt.key+": "+tt.value, "decode", want)
			reject(t, bare, fmt.Sprintf(`{%q:%s}`, tt.key, tt.value), "decode", want)
		})
	}

	for _, tt := range []struct {
		key, value string
		want       exitchoice.File
	}{
		{"default", "auto", exitchoice.File{Default: new("auto")}},
		{"paths", fmt.Sprintf("{A: [%q, %q]}", first, last), exitchoice.File{Paths: map[string][]schema.Addr{"A": {addr(2), addr(1)}}}},
		{"fallback", "uplink", exitchoice.File{Fallback: new("uplink")}},
		{"forward", "[A]", exitchoice.File{Forward: []string{"A"}}},
		{"inbound", "[443/tcp]", exitchoice.File{Inbound: []string{"443/tcp"}}},
		{"lan", "['2001:db8:2::/64']", exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("2001:db8:2::/64")}}},
	} {
		t.Run("key alias "+tt.key, func(t *testing.T) {
			plain := "cap:\n  default: &k '" + tt.key + "'\n  exit:\n    *k : " + tt.value
			tagged := strings.Replace(plain, "&k ", "&k !!merge ", 1)
			check(t, inCap, capExit+tt.key+": "+tt.value, tt.want, "")
			check(t, inCap, plain, tt.want, "")
			reject(t, inCap, tagged, "walk", "line 4: "+mergeErr)
			type other exitchoice.File
			for _, body := range []string{plain, tagged} {
				var doc struct {
					Cap struct {
						Default *string
						Exit    other
					}
				}
				if err := decode(body, &doc); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(exitchoice.File(doc.Cap.Exit), tt.want) {
					t.Errorf("%q unrelated exit = %#v, want %#v", body, doc.Cap.Exit, tt.want)
				}
			}
		})
	}
	t.Run("null outside file fallback", func(t *testing.T) {
		type other exitchoice.File
		var doc struct {
			Fallback *string
			Exit     other
		}
		if err := decode("fallback: &n null\nexit: {fallback: *n}", &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Fallback != nil || doc.Exit.Fallback != nil {
			t.Error("null fallback set a pointer")
		}
	})
	t.Run("policy names in paths", func(t *testing.T) {
		body := fmt.Sprintf(`cap:
  default: null
  anchor: null
  keys: null
  exit:
    paths:
      forward: [%[1]q]
      inbound: [%[1]q]
      lan: [%[1]q]
      fallback: [%[1]q]`, first)
		check(t, inCap, body, exitchoice.File{Paths: map[string][]schema.Addr{
			"forward": {addr(2)}, "inbound": {addr(2)}, "lan": {addr(2)}, "fallback": {addr(2)},
		}}, "")
	})

	t.Run("null fallback", func(t *testing.T) {
		const (
			bareNull   = "line 1: fallback is null"
			nestedNull = "line 3: cap.exit.fallback is null"
		)
		for _, field := range []string{"fallback:", "fallback: null", "fallback: ~", "fallback:\n      null", binaryFall + "null"} {
			reject(t, bare, field, "walk", bareNull)
			reject(t, inCap, capExit+field, "walk", nestedNull)
		}
		reject(t, bare, `{"fallback":null}`, "walk", bareNull)
		reject(t, inCap, `{"cap":{"exit":{"fallback":null}}}`, "walk", "line 1: cap.exit.fallback is null")
		reject(t, bare, "lan: &n null\nfallback: *n", "walk", "line 2: fallback is null")
		reject(t, inCap, nullAnchor+"fallback: *n", "walk", "line 4: cap.exit.fallback is null")
		reject(t, bare, "default: &k fallback\n*k : null", "walk", "line 2: fallback is null")
		reject(t, inCap, "cap:\n  default: &k fallback\n  exit:\n    *k : null", "walk", "line 4: cap.exit.fallback is null")
	})

	for _, tt := range []struct {
		key   string
		empty exitchoice.File
		line  int
	}{
		{"forward", exitchoice.File{Forward: []string{}}, 6},
		{"inbound", exitchoice.File{Inbound: []string{}}, 5},
		{"lan", exitchoice.File{LAN: []schema.Prefix{}}, 5},
	} {
		t.Run(tt.key+" null entries", func(t *testing.T) {
			items := "\n      - *n"
			if tt.key == "forward" {
				items = "\n      - A" + items
			}
			for _, suffix := range []string{"", next + "fallback: none", next + "fallback: uplink"} {
				reject(t, inCap, nullAnchor+tt.key+":"+items+suffix, "walk", fmt.Sprintf("line %d: a cap.exit.%s entry is null", tt.line, tt.key))
				reject(t, inCap, capExit+tt.key+":\n      - null"+suffix, "walk", "line 4: a cap.exit."+tt.key+" entry is null")
			}
			reject(t, bare, fmt.Sprintf(`{%q:[null]}`, tt.key), "walk", "line 1: a "+tt.key+" entry is null")
		})
		t.Run(tt.key+" absent or empty", func(t *testing.T) {
			check(t, inCap, capExit+tt.key+": null", exitchoice.File{}, "")
			for fallback, wantErr := range map[string]string{"none": noneNeedsDefault, "uplink": ""} {
				prefix := "fallback: " + fallback + "\n" + tt.key + ": "
				check(t, bare, prefix+"null", exitchoice.File{Fallback: new(fallback)}, wantErr)
				empty := tt.empty
				empty.Fallback = new(fallback)
				check(t, bare, prefix+"[]", empty, wantErr)
			}
		})
	}

	for _, tt := range []struct {
		name, key, value string
		want             exitchoice.File
		wantErr          string
	}{
		{"none alone", "fallback", `"none"`, exitchoice.File{Fallback: new("none")}, noneNeedsDefault},
		{"uplink alone", "fallback", `"uplink"`, exitchoice.File{Fallback: new("uplink")}, ""},
		{"empty fallback", "fallback", `""`, exitchoice.File{Fallback: new("")}, "cap.exit: fallback is empty"},
		{"quoted null fallback", "fallback", `"null"`, exitchoice.File{Fallback: new("null")}, `kernel: cap.exit fallback "null" is neither "uplink" nor "none"`},
		{"numeric fallback", "fallback", "7", exitchoice.File{Fallback: new("7")}, `kernel: cap.exit fallback "7" is neither "uplink" nor "none"`},
		{"numeric inbound", "inbound", "[7]", exitchoice.File{Inbound: []string{"7"}}, `kernel: cap.exit inbound "7" is not <port>/<protocol> or <first>-<last>/<protocol>`},
		{"forward scalars", "forward", "[7, true]", exitchoice.File{Forward: []string{"7", "true"}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			field := tt.key + ": " + tt.value
			check(t, bare, field, tt.want, tt.wantErr)
			check(t, inCap, capExit+field, tt.want, tt.wantErr)
			check(t, bare, fmt.Sprintf(`{%q:%s}`, tt.key, tt.value), tt.want, tt.wantErr)
		})
	}
	t.Run("all fields", func(t *testing.T) {
		want := exitchoice.File{
			Paths:    wantPaths,
			Default:  new("Main.one"),
			Forward:  []string{"z7*", "a?"},
			Inbound:  []string{"8000-8009/udp", "443/tcp"},
			LAN:      []schema.Prefix{schema.MustPrefix("2001:db8:2::/64"), schema.MustPrefix("192.0.2.128/25")},
			Fallback: new("none"),
		}
		check(t, bare, paths+`default: Main.one
forward: ["z7*", "a?"]
inbound: ["8000-8009/udp", "443/tcp"]
lan: ["2001:db8:2::/64", "192.0.2.128/25"]
fallback: none`, want, "")
		check(t, bare, strings.TrimSuffix(json, "}")+`,
"forward":["z7*","a?"],
"inbound":["8000-8009/udp","443/tcp"],
"lan":["2001:db8:2::/64","192.0.2.128/25"],
"fallback":"none"}`, want, "")
	})
}

func TestExitMemberMergeTagAtLoad(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"default", "auto"},
		{"paths", "{}"},
		{"fallback", "uplink"},
		{"forward", "[]"},
		{"inbound", "[]"},
		{"lan", "[]"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			for _, form := range []struct {
				name, anchor, key string
				refuse            bool
			}{
				{"ordinary alias", "", "*k ", false},
				{"unused tag", "!!merge ", tc.key, false},
				{"direct tag", "", "!!merge '" + tc.key + "'", true},
				{"alias tag", "!!merge ", "*k ", true},
			} {
				t.Run(form.name, func(t *testing.T) {
					anchor := "  tun: &k " + form.anchor + "'" + tc.key + "'\n"
					body := exitLeafBody("yaml", "\n    "+form.key+": "+tc.value)
					body = strings.Replace(body, "\nlink:\n", "\nlink:\n"+anchor, 1)
					cfg, err := loadYAML(t, body)
					if form.refuse {
						prefix, _, found := strings.Cut(body, "\n    "+form.key+":")
						if !found {
							t.Fatal("missing test key")
						}
						line := strings.Count(prefix, "\n") + 2
						want := fmt.Sprintf(": line %d: a merge key is refused, since toml and json have no spelling for one", line)
						if cfg != nil || err == nil || !strings.HasSuffix(err.Error(), want) {
							t.Errorf("Load returned a config %t and error %v, want refusal at the written key%s", cfg != nil, err, want)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if cfg.Link.TUN != tc.key || cfg.Cap.Exit == nil {
						t.Fatalf("got tun %q and exit %+v, want tun %q and an exit block", cfg.Link.TUN, cfg.Cap.Exit, tc.key)
					}
					if tc.key == "default" && (cfg.Cap.Exit.Default == nil || *cfg.Cap.Exit.Default != "auto") {
						t.Error("the written default was lost")
					}
					if tc.key == "paths" && cfg.Cap.Exit.Paths == nil {
						t.Error("the written paths were lost")
					}
				})
			}
		})
	}
}
