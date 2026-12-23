//go:build !linux

package procscan

import (
	"context"
	"testing"
)

func TestSnapshotUnsupportedOnNonLinux(t *testing.T) {
	_, err := Snapshot(context.Background())
	if err == nil {
		t.Fatal("expected error on non-Linux")
	}
	if err.Error() != "procscan: 仅支持 Linux" {
		t.Errorf("err = %q, want %q", err.Error(), "procscan: 仅支持 Linux")
	}
}
