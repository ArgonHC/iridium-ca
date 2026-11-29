package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type doc struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func TestPutGetReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *Tx) error {
		if err := tx.Put("docs", "a", doc{"alpha", 1}); err != nil {
			return err
		}
		v, ok, err := Get[doc](tx, "docs", "a")
		if err != nil || !ok || v.Name != "alpha" {
			t.Fatalf("read-your-writes failed: %v %v %v", v, ok, err)
		}
		return tx.Put("docs", "b", doc{"beta", 2})
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *Tx) error { return tx.Delete("docs", "b") }); err != nil {
		t.Fatal(err)
	}
	// failed transaction must not persist anything
	boom := errors.New("boom")
	if err := db.Update(func(tx *Tx) error {
		tx.Put("docs", "c", doc{"gamma", 3})
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal("expected boom")
	}
	db.Close()

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.View(func(tx *Tx) error {
		if !tx.Has("docs", "a") || tx.Has("docs", "b") || tx.Has("docs", "c") {
			t.Fatalf("unexpected state after replay")
		}
		all, _ := All[doc](tx, "docs", nil)
		if len(all) != 1 {
			t.Fatalf("want 1 doc, got %d", len(all))
		}
		return nil
	})
}

func TestLockAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Update(func(tx *Tx) error { return tx.Put("t", "1", doc{"x", 1}) })
	if _, err := Open(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open should fail with ErrLocked, got %v", err)
	}
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	ro.View(func(tx *Tx) error {
		if !tx.Has("t", "1") {
			t.Fatal("read-only view misses committed data")
		}
		return nil
	})
	if err := ro.Update(func(tx *Tx) error { return nil }); !errors.Is(err, ErrReadOnly) {
		t.Fatal("read-only store accepted an update")
	}
}

func TestTornTailIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	db.Update(func(tx *Tx) error { return tx.Put("t", "1", doc{"ok", 1}) })
	db.Close()
	// simulate a crash in the middle of a write
	f, _ := os.OpenFile(filepath.Join(dir, walFile), os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte{0, 0, 0, 50, 1, 2, 3, 4, '{', '"'})
	f.Close()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.View(func(tx *Tx) error {
		if !tx.Has("t", "1") {
			t.Fatal("lost committed record")
		}
		return nil
	})
	if err := db.Update(func(tx *Tx) error { return tx.Put("t", "2", doc{"after", 2}) }); err != nil {
		t.Fatal(err)
	}
}

func TestCompactionAndSnapshotRestore(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	db.CompactBytes = 512
	for i := 0; i < 50; i++ {
		i := i
		if err := db.Update(func(tx *Tx) error {
			return tx.Put("t", string(rune('a'+i%26))+string(rune('a'+i/26)), doc{"v", i})
		}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := db.WriteSnapshot(&buf); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, _ = Open(dir)
	n := 0
	db.View(func(tx *Tx) error { n = tx.Count("t"); return nil })
	db.Close()
	if n != 50 {
		t.Fatalf("after compaction+replay want 50, got %d", n)
	}
	dir2 := t.TempDir()
	if err := RestoreSnapshot(dir2, &buf); err != nil {
		t.Fatal(err)
	}
	db2, _ := Open(dir2)
	defer db2.Close()
	db2.View(func(tx *Tx) error { n = tx.Count("t"); return nil })
	if n != 50 {
		t.Fatalf("restored store has %d docs", n)
	}
}
