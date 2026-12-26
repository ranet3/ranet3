// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"cmp"
	"encoding/xml"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"ranet3.com/pkgs/raweb3/ui"
)

// bare pages mark the tables they chart with data-unit and write them as XML
var chartTable = regexp.MustCompile(`(?s)<table\s+[^>]*\bdata-unit="[^"]*".*?</table>`)

type measurements struct {
	Unit    string `xml:"data-unit,attr"`
	Stat    string `xml:"data-stat,attr"`
	Columns []struct {
		Short string `xml:"abbr,attr"`
		Name  string `xml:",chardata"`
		Span  string `xml:"span"`
		Kind  string `xml:"small"`
	} `xml:"thead>tr>th"`
	Rows []struct {
		Name  string  `xml:"data-series,attr"`
		Max   float64 `xml:"data-max,attr"`
		Cells []struct {
			Value string `xml:",chardata"`
			Range string `xml:"small"`
		} `xml:"td"`
	} `xml:"tbody>tr"`
}

// each named row supplies one comparison
func addSeries(components map[string]templ.Component, body []byte) error {
	for _, raw := range chartTable.FindAll(body, -1) {
		var table measurements
		if err := xml.Unmarshal(raw, &table); err != nil {
			return fmt.Errorf("chart table: %w", err)
		}
		for _, row := range table.Rows {
			if row.Name == "" {
				continue
			}
			chart := "chart-" + row.Name
			if components[chart] != nil {
				return fmt.Errorf("duplicate series %q", row.Name)
			}
			if len(row.Cells) == 0 || len(row.Cells) != len(table.Columns) {
				return fmt.Errorf("series %q has %d values for %d columns", row.Name, len(row.Cells), len(table.Columns))
			}
			bars := make([]ui.Bar, len(row.Cells))
			for i, cell := range row.Cells {
				column := table.Columns[i]
				name := cmp.Or(column.Short, strings.TrimSpace(column.Name+column.Span+" "+column.Kind))
				value := strings.TrimSpace(cell.Value)
				n, err := strconv.ParseFloat(value, 64)
				if err != nil || !(n >= 0 && n <= row.Max && row.Max > 0 && !math.IsInf(row.Max, 1)) {
					return fmt.Errorf("series %q has value %q outside 0 to %g", row.Name, value, row.Max)
				}
				if strings.TrimSpace(cell.Range) == "" {
					return fmt.Errorf("series %q has no range for %s", row.Name, name)
				}
				bars[i] = ui.Bar{Name: name, Value: value, Range: cell.Range, Width: fmt.Sprintf("%.4g%%", n/row.Max*100)}
			}
			components[chart] = ui.Comparison(table.Unit, table.Stat, bars)
		}
	}
	return nil
}
