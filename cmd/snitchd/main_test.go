package main

import (
	"errors"
	"os"
	"testing"
)

// Even with privileges a unit test must never attach an iterator to the host.
// Tests of successful walks supply their own in-memory implementation.
func TestMain(m *testing.M) {
	loadOwners = func() (ownersIterator, error) {
		return ownersIterator{}, errors.New("owner iterator disabled in unit tests")
	}
	os.Exit(m.Run())
}
