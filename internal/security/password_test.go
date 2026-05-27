package security

import "testing"

func TestBcryptHasherCompareDummy(t *testing.T) {
	hasher := NewBcryptHasher()

	if err := hasher.CompareDummy(dummyPassword); err != nil {
		t.Fatalf("CompareDummy() error = %v, want nil", err)
	}
}

func TestBcryptHasherCompareDummyMismatch(t *testing.T) {
	hasher := NewBcryptHasher()

	if err := hasher.CompareDummy("not-the-dummy-password"); err == nil {
		t.Fatal("CompareDummy() error = nil, want mismatch error")
	}
}
