// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"testing"
	"time"
)

const segmentReadLimit = 5 * time.Second

func TestSegmentCountersKeepAnswersWithinDrops(t *testing.T) {
	var m Mesh
	answerRead := make(chan struct{})
	dropRead := make(chan struct{})
	continueRead := make(chan struct{})
	read := make(chan SegmentCounters, 1)
	go func() {
		read <- m.readSegmentCounters(func() uint64 {
			answer := m.segmentsAnswered.Load()
			close(answerRead)
			<-continueRead
			return answer
		}, func() uint64 {
			drop := m.segmentsDropped.Load()
			close(dropRead)
			<-continueRead
			return drop
		})
	}()

	select {
	case <-answerRead:
	case <-dropRead:
	case <-time.After(segmentReadLimit):
		t.Fatal("the reader did not load either counter")
	}
	m.segmentsDropped.Add(1)
	m.segmentsAnswered.Add(1)
	close(continueRead)
	select {
	case got := <-read:
		if got.Answered != 0 || got.Dropped != 1 {
			t.Errorf("one dropped and answered packet straddling a read gave %+v", got)
		}
	case <-time.After(segmentReadLimit):
		t.Fatal("the reader did not finish")
	}
}
