package header

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// FuzzHeaderDecrypt feeds attacker-controlled 512-byte headers to Decrypt:
// it must never panic, and anything it accepts must round-trip through
// Encrypt. Run with a time budget, e.g.
//
//	go test -run '^$' -fuzz FuzzHeaderDecrypt -fuzztime 60s ./internal/header
func FuzzHeaderDecrypt(f *testing.F) {
	h := &Header{
		Version: FormatVersion, MinProgVersion: MinProgramVersion,
		VolumeSize: 3932160, MKScopeOffset: 131072, EncAreaSize: 3932160,
		SectorSize: 512,
	}
	if _, err := rand.Read(h.MasterKey[:]); err != nil {
		f.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0xA5}, SaltSize)
	key := bytes.Repeat([]byte{0x5A}, KeySize)
	raw, err := h.Encrypt(salt, key)
	if err != nil {
		f.Fatal(err)
	}
	flip := append([]byte(nil), raw...)
	flip[300] ^= 0xFF
	f.Add(raw)
	f.Add(flip)
	f.Add(make([]byte, Size))
	f.Add(bytes.Repeat([]byte{0xFF}, Size))
	f.Fuzz(func(t *testing.T, data []byte) {
		buf := make([]byte, Size)
		copy(buf, data)
		got, err := Decrypt(buf, key)
		if err != nil {
			return
		}
		if got == nil {
			t.Fatal("nil header with nil error")
		}
		raw2, err := got.Encrypt(salt, key)
		if err != nil {
			t.Fatalf("re-encrypt: %v", err)
		}
		got2, err := Decrypt(raw2, key)
		if err != nil || *got2 != *got {
			t.Fatalf("round trip mismatch: %v / %+v vs %+v", err, got2, got)
		}
	})
}
