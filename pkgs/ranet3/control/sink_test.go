// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

// anotherNode is a program of its own that serves a node, by what control exports alone.
type anotherNode struct {
	control.Source
	asked  string
	choice *control.ExitChoice
}

func (n *anotherNode) took(verb string) (control.Result, error) {
	n.asked = verb
	return control.Result{Detail: verb}, nil
}

func (n *anotherNode) SetSubsystem(context.Context, control.Subsystem, bool) (control.Result, error) {
	return n.took("subsystem")
}
func (n *anotherNode) Redial(context.Context, string, bool) (control.Result, error) {
	return n.took("redial")
}
func (n *anotherNode) Rekey(context.Context, string, bool) (control.Result, error) {
	return n.took("rekey")
}
func (n *anotherNode) Reload(context.Context) (control.Result, error) { return n.took("reload") }
func (n *anotherNode) Down(context.Context) (control.Result, error)   { return n.took("down") }
func (n *anotherNode) Up(context.Context) (control.Result, error)     { return n.took("up") }
func (n *anotherNode) UseExit(_ context.Context, choice *control.ExitChoice) (control.Result, error) {
	n.choice = choice
	return n.took("exit use")
}
func (n *anotherNode) ClearExit(context.Context) (control.Result, error) { return n.took("exit clear") }

// Another program gets each verb, and the choice of an exit in a type of this package.
func TestSinkOfAnotherProgram(t *testing.T) {
	segments := []netip.Addr{netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1")}
	for _, tc := range []struct {
		path, body, verb string
		choice           *control.ExitChoice
	}{
		{control.PathDisable, `{"subsystem":"steering"}`, "subsystem", nil},
		{control.PathEnable, `{"subsystem":"steering"}`, "subsystem", nil},
		{control.PathRedial, `{"all":true}`, "redial", nil},
		{control.PathRekey, `{"all":true}`, "rekey", nil},
		{control.PathReload, "", "reload", nil},
		{control.PathDown, "", "down", nil},
		{control.PathUp, "", "up", nil},
		{control.PathExitUse, `{"exit":"west"}`, "exit use", &control.ExitChoice{Kind: control.ExitKindPath, Name: "west"}},
		{control.PathExitUse, `{"exit":"auto"}`, "exit use", &control.ExitChoice{Kind: control.ExitKindAuto}},
		{control.PathExitUse, `{"sids":["2001:db8::2","2001:db8::1"]}`, "exit use", &control.ExitChoice{Kind: control.ExitKindList, SIDs: segments}},
		{control.PathExitUse, `{"exit":"default"}`, "exit use", nil},
		{control.PathExitClear, "", "exit clear", nil},
	} {
		node, answer := &anotherNode{}, httptest.NewRecorder()
		control.Handler(node).ServeHTTP(answer, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		if answer.Code != http.StatusOK || node.asked != tc.verb || !reflect.DeepEqual(node.choice, tc.choice) {
			t.Errorf("%s %s answered %d with %q and reached %q with %+v, want %s with %+v",
				tc.path, tc.body, answer.Code, answer.Body, node.asked, node.choice, tc.verb, tc.choice)
		}
	}
}

// A type of an internal package in one of these would keep every program outside this module from implementing it.
func TestNoInterfaceNamesAnInternalType(t *testing.T) {
	for _, of := range []reflect.Type{reflect.TypeFor[control.Source](), reflect.TypeFor[control.Sink](), reflect.TypeFor[control.ExitSource]()} {
		for i := range of.NumMethod() {
			method := of.Method(i)
			for at := range method.Type.NumIn() + method.Type.NumOut() {
				named := method.Type
				if at < method.Type.NumIn() {
					named = named.In(at)
				} else {
					named = named.Out(at - method.Type.NumIn())
				}
				for named.PkgPath() == "" && (named.Kind() == reflect.Pointer || named.Kind() == reflect.Slice) {
					named = named.Elem()
				}
				if strings.Contains(named.PkgPath()+"/", "/internal/") {
					t.Errorf("%s.%s names %v", of, method.Name, named)
				}
			}
		}
	}
}
