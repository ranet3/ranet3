// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestUnselectedExitPath(t *testing.T) {
	const (
		main     = "[\"3fff:b:0:206::1\"]"
		valid    = "[\"3fff:b:0:306::3\", \"3fff:b:0:206::1\"]"
		repeated = "[\"3fff:b:0:306::3\", \"3fff:b:0:306::3\"]"
		refusal  = "cap.exit.paths[\"Backup\"]: exit path repeats segment 3fff:b:0:306::3"
	)
	first := schema.Addr{Addr: netip.MustParseAddr("3fff:b:0:306::3")}
	last := schema.Addr{Addr: netip.MustParseAddr("3fff:b:0:206::1")}
	for _, tt := range []struct {
		name, setting string
		want          exitchoice.Resolution
	}{
		{"no default", "", exitchoice.Resolution{State: "none"}},
		{"other default", "default = \"Main\"\n", exitchoice.Resolution{State: "path", Name: "Main", SIDs: []netip.Addr{last.Addr}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkLoad := func(mainPath, backup, wantErr string) *Config {
				t.Helper()
				body := exitLeafBody("toml", tt.setting+"[cap.exit.paths]\n"+
					"Main = "+mainPath+"\nBackup = "+backup+"\n"+
					"[cap.segment]\nsource = \"3fff:b:0:100::1\"\n")
				c, err := loadTOML(t, body)
				if wantErr != "" {
					if c != nil || err == nil || err.Error() != wantErr {
						t.Errorf("Load returned a config: %t, error %v, want nil and %q", c != nil, err, wantErr)
					}
					return nil
				}
				if err != nil || c == nil {
					t.Fatalf("Load refused a valid Backup path: %v", err)
				}
				if c.Cap.Exit == nil || !slices.Equal(c.Cap.Exit.Paths["Backup"], []schema.Addr{first, last}) {
					t.Fatalf("Load lost the Backup path: %+v", c.Cap.Exit)
				}
				if tt.setting == "" && c.Cap.Exit.Default != nil {
					t.Fatalf("Load supplied default %q", *c.Cap.Exit.Default)
				}
				return c
			}

			checkLoad(main, valid, "")
			checkLoad(main, repeated, refusal)
			if tt.setting != "" {
				// Backup sorts before Main even when the default is written first and also invalid.
				checkLoad("[]", repeated, refusal)
			}
			c := checkLoad(main, valid, "")

			if err := c.Validate(); err != nil {
				t.Fatalf("Validate refused a valid Backup path: %v", err)
			}
			backup := c.Cap.Exit.Paths["Backup"]
			backup[1] = first
			if err := c.Validate(); err == nil || err.Error() != refusal {
				t.Errorf("Validate returned %v, want %q", err, refusal)
			}
			backup[1] = last
			if err := c.Validate(); err != nil {
				t.Fatalf("Validate refused the restored Backup path: %v", err)
			}

			choice := exitchoice.Choice{Kind: "path", Name: "Backup"}
			if err := c.CheckExitRequest(c.Cap.Exit, choice, false); err != nil {
				t.Fatalf("Backup unavailable: %v", err)
			}
			got, err := c.ResolveExit(c.Cap.Exit, nil, nil)
			if err != nil || got.State != tt.want.State || got.Name != tt.want.Name || !slices.Equal(got.SIDs, tt.want.SIDs) {
				t.Errorf("ResolveExit without a saved choice returned %+v, %v, want %+v", got, err, tt.want)
			}
		})
	}
}
