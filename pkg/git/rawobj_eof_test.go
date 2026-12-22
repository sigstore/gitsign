package git

import (
	"bytes"
	"strings"
	"testing"
)

func TestSplitCommit_PreservesMissingTrailingNewline(t *testing.T) {
	raw := []byte("tree deadbeef\nauthor a <a@b> 0 +0000\ncommitter a <a@b> 0 +0000\n\nhello without newline")
	cs, err := SplitCommit(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("SplitCommit: %v", err)
	}
	if !bytes.Equal(cs.Payload, raw) {
		t.Fatalf("SplitCommit mutated bytes:\n got: %q\nwant: %q", cs.Payload, raw)
	}
}

func TestSplitTag_PreservesMissingTrailingNewline(t *testing.T) {
	raw := []byte("object deadbeef\ntype commit\ntag v1.0\ntagger a <a@b> 0 +0000\n\ntag without newline")
	ts, err := SplitTag(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("SplitTag: %v", err)
	}
	if !bytes.Equal(ts.Payload, raw) {
		t.Fatalf("SplitTag mutated bytes:\n got: %q\nwant: %q", ts.Payload, raw)
	}
}

func TestSplitCommit_PreservesTrailingNewline(t *testing.T) {
	raw := []byte("tree deadbeef\nauthor a <a@b> 0 +0000\ncommitter a <a@b> 0 +0000\n\nhello with newline\n")
	cs, err := SplitCommit(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("SplitCommit: %v", err)
	}
	if !bytes.Equal(cs.Payload, raw) {
		t.Fatalf("SplitCommit mutated bytes:\n got: %q\nwant: %q", cs.Payload, raw)
	}
}

func TestSplitCommit_DuplicateHeaderAfterSigEndsProperly(t *testing.T) {
	raw := "tree deadbeef\ngpgsig -----BEGIN SIGNED MESSAGE-----\n abc\n -----END SIGNED MESSAGE-----\ngpgsig -----BEGIN SIGNED MESSAGE-----\n def\n -----END SIGNED MESSAGE-----\n\nmsg\n"
	if _, err := SplitCommit(strings.NewReader(raw)); err == nil {
		t.Fatal("expected duplicate gpgsig error")
	}
}
