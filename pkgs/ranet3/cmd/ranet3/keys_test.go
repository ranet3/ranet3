// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"go/ast"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// a JSON key is one lowercase word, with detail nested under the object that owns it
// oldkeys.txt lists those that break this rule and takes no new line, which CI holds against the base of a pull request
func TestJSONKeyIsOneLowercaseWord(t *testing.T) {
	word := regexp.MustCompile(`^([a-z0-9]*|-)$`)
	listed, err := os.ReadFile("testdata/oldkeys.txt")
	if err != nil {
		t.Fatal(err)
	}
	left := strings.Fields(string(listed))
	files, parsed := daemonSources(t, 0)
	for _, file := range parsed {
		ast.PreorderStack(file, nil, func(node ast.Node, above []ast.Node) bool {
			field, ok := node.(*ast.Field)
			if !ok || field.Tag == nil {
				return true
			}
			tag, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				t.Fatal(err)
			}
			key, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			if word.MatchString(key) {
				return true
			}
			name := file.Name.Name
			for _, node := range above {
				if spec, ok := node.(*ast.TypeSpec); ok {
					name += "." + spec.Name.Name
				}
			}
			name += "." + key
			if i := slices.Index(left, name); i >= 0 {
				left = slices.Delete(left, i, i+1)
			} else {
				t.Errorf("%s: the key of %s is not one lowercase word", files.Position(field.Pos()), name)
			}
			return true
		})
	}
	for _, name := range left {
		t.Errorf("%s is gone, so its line goes from testdata/oldkeys.txt", name)
	}
}
