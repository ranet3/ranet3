// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"strings"
	"testing"

	"github.com/a-h/templ"
)

const results = `<table data-unit="ms" data-stat="Pooled p99">
<thead><tr><th abbr="One">First</th><th><span>Two</span><small>kernel</small></th></tr></thead>
<tbody><tr><td>9</td><td>8</td></tr></tbody>
<tbody><tr data-series="delay" data-max="5"><td>2.50<small>2-3</small></td><td>4<small>3-5</small></td></tr></tbody>
</table>`

func TestSeriesRefusesAmbiguousOrIncompleteData(t *testing.T) {
	for _, tc := range []struct{ from, to, want string }{
		{"</table>", "</table>\n" + results, "duplicate"},
		{`<th abbr="One">First</th>`, "", "columns"},
		{"2.50", "bad", "value"},
		{"2.50", "6", "value"},
		{"2.50", "-1", "value"},
		{"2.50", "NaN", "value"},
		{`data-max="5"`, `data-max="Inf"`, "value"},
		{` data-max="5"><td>2.50<small>2-3</small></td><td>4<`, `><td>0<small>2-3</small></td><td>0<`, "value"},
		{"<small>2-3</small>", "", "range"},
		{"<small>2-3</small>", "<small> </small>", "range"},
	} {
		body := strings.Replace(results, tc.from, tc.to, 1)
		if err := addSeries(map[string]templ.Component{}, []byte(body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s to %s got %v, want %s", tc.from, tc.to, err, tc.want)
		}
	}
}
