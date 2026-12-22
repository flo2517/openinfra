package main

import (
	"strings"
	"testing"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QD1b: the client never loops on a faulty node's pages.
func TestNextDeadLetterPageRefusesAnEmptyPageThatSaysMore(t *testing.T) {
	_, done, err := nextDeadLetterPage(5, &queuev1.DeadLetterReadResponse{More: true, NextAfter: 9})
	if err == nil || !strings.Contains(err.Error(), "empty") || done {
		t.Fatalf("an empty page that says more must be refused, got done=%v err=%v", done, err)
	}
}

func TestNextDeadLetterPageRefusesACursorThatDoesNotMove(t *testing.T) {
	resp := &queuev1.DeadLetterReadResponse{More: true, Entries: []*queuev1.ReceiveResponse{{Sequence: 3}}, NextAfter: 5}
	if _, _, err := nextDeadLetterPage(5, resp); err == nil || !strings.Contains(err.Error(), "did not advance") {
		t.Fatalf("a cursor that does not move past the request must be refused, got %v", err)
	}
}

func TestNextDeadLetterPageFollowsAMovingCursor(t *testing.T) {
	resp := &queuev1.DeadLetterReadResponse{More: true, Entries: []*queuev1.ReceiveResponse{{Sequence: 7}}, NextAfter: 7}
	next, done, err := nextDeadLetterPage(5, resp)
	if err != nil || done || next != 7 {
		t.Fatalf("a moving cursor must continue from it: next=%d done=%v err=%v", next, done, err)
	}
}

func TestNextDeadLetterPageStopsWhenNoMoreFollow(t *testing.T) {
	_, done, err := nextDeadLetterPage(5, &queuev1.DeadLetterReadResponse{})
	if err != nil || !done {
		t.Fatalf("a page without more must end the read: done=%v err=%v", done, err)
	}
}
