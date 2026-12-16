package secret

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestBuffer_NewRevealAndDestroy(t *testing.T) {
	src := []byte("super-secret-database-password")
	expected := bytes.Clone(src)

	buf, err := NewBuffer(src)
	if err != nil {
		t.Fatalf("NewBuffer: %v", err)
	}

	// Caller slice must be wiped on NewBuffer construction.
	for i, b := range src {
		if b != 0x00 {
			t.Fatalf("source slice[%d] = %#x, want 0x00", i, b)
		}
	}

	if buf.Len() != len(expected) {
		t.Fatalf("Len() = %d, want %d", buf.Len(), len(expected))
	}
	if buf.IsDestroyed() {
		t.Fatal("fresh buffer reported IsDestroyed() == true")
	}

	err = buf.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, expected) {
			t.Fatalf("Reveal got %q, want %q", raw, expected)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}

	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !buf.IsDestroyed() || buf.Len() != 0 {
		t.Fatalf("after Destroy: IsDestroyed=%v Len=%d", buf.IsDestroyed(), buf.Len())
	}

	// Idempotent Destroy.
	if err := buf.Destroy(); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}

	// Fail-closed after Destroy.
	if err := buf.Reveal(func([]byte) error { return nil }); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("Reveal after Destroy = %v, want ErrBufferDestroyed", err)
	}
}

func TestBuffer_NilAndEmpty(t *testing.T) {
	var nilBuf *Buffer
	if !nilBuf.IsDestroyed() || nilBuf.Len() != 0 {
		t.Fatalf("nil Buffer: IsDestroyed=%v Len=%d", nilBuf.IsDestroyed(), nilBuf.Len())
	}
	if err := nilBuf.Destroy(); err != nil {
		t.Fatalf("nil Buffer Destroy: %v", err)
	}
	if err := nilBuf.Reveal(func([]byte) error { return nil }); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("nil Buffer Reveal = %v, want ErrBufferDestroyed", err)
	}

	empty, err := NewBuffer(nil)
	if err != nil {
		t.Fatalf("NewBuffer(nil): %v", err)
	}
	defer func() { _ = empty.Destroy() }()

	if empty.Len() != 0 {
		t.Fatalf("empty.Len() = %d, want 0", empty.Len())
	}
	if err := empty.Reveal(func(raw []byte) error {
		if len(raw) != 0 {
			t.Fatalf("empty Reveal len = %d, want 0", len(raw))
		}
		return nil
	}); err != nil {
		t.Fatalf("empty Reveal: %v", err)
	}
}

func TestBuffer_NoUnsafeLeakageMethods(t *testing.T) {
	forbidden := []string{
		"String",
		"GoString",
		"Bytes",
		"MarshalJSON",
		"MarshalText",
		"MarshalBinary",
		"Value",
	}

	ptrType := reflect.TypeOf(&Buffer{})
	valType := reflect.TypeOf(Buffer{})

	for _, name := range forbidden {
		if _, ok := ptrType.MethodByName(name); ok {
			t.Fatalf("*secret.Buffer must not expose %s()", name)
		}
		if _, ok := valType.MethodByName(name); ok {
			t.Fatalf("secret.Buffer must not expose %s()", name)
		}
	}

	// Formatting a Buffer with %v / %+v must not print secret contents.
	buf, err := NewBuffer([]byte("canary-secret-never-printed"))
	if err != nil {
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	formatted := fmt.Sprintf("%v %+v %#v", buf, buf, buf)
	if bytes.Contains([]byte(formatted), []byte("canary-secret-never-printed")) {
		t.Fatalf("fmt formatting leaked secret payload: %s", formatted)
	}
}
