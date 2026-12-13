// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"testing"
	"time"
)

// SendBatch is how many datagrams the mux hands its bind in one send
const SendBatch = espSendBatch

// AnsweringMux is a mux to to whose bind answers each send with the next of answers, and the datagrams of each send made
func AnsweringMux(t testing.TB, to Endpoint, answers ...error) (*Mux, func() []int) {
	t.Helper()
	bind := &answeringBind{answers: answers}
	hub := &Hub{bind: bind, muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now()}
	hub.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}})
	mux, err := hub.newMux(to, true)
	if err != nil {
		t.Fatal(err)
	}
	return mux, func() []int { return bind.sends }
}
