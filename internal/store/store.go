// Package store implements Iridium's embedded, journaled key-value store.
//
// Data lives in memory as JSON documents grouped into tables. Every committed
// transaction is appended to a write-ahead log (wal.log) as one length-prefixed,
// CRC-protected record and fsync'ed before it becomes visible. The log is
// periodically compacted into snapshot.json (written to a temp file, fsync'ed and
// atomically renamed). On startup the snapshot is loaded and newer log records
// are replayed; a torn record at the end of the log (crash during write) is
// discarded.
//
// The store is designed for a single writer process. Open takes an exclusive
// flock on the data directory; OpenReadOnly takes no lock and never writes.
package store

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	snapshotFile = "snapshot.json"
	walFile      = "wal.log"
	lockFile     = "LOCK"
	maxRecord    = 256 << 20
	// DefaultCompactBytes is the WAL size after which a snapshot is written.
	DefaultCompactBytes = 64 << 20
)

var (
	ErrReadOnly = errors.New("store: database opened read-only")
	ErrLocked   = errors.New("store: data directory is locked by another process (is the iridium service running?)")
	crcTable    = crc32.MakeTable(crc32.Castagnoli)
)

type snapshot struct {
	Version int                                   `json:"version"`
	Seq     uint64                                `json:"seq"`
	Tables  map[string]map[string]json.RawMessage `json:"tables"`
}

type walOp struct {
	T string          `json:"t"`
	I string          `json:"i"`
	V json.RawMessage `json:"v,omitempty"`
	D bool            `json:"d,omitempty"`
}

type walRecord struct {
	S uint64  `json:"s"`
	R []walOp `json:"r"`
}

// DB is an open store.
type DB struct {
	mu           sync.RWMutex
	dir          string
	readOnly     bool
	lock         *os.File
	wal          *os.File
	walSize      int64
	seq          uint64
	tables       map[string]map[string]json.RawMessage
	CompactBytes int64
	closed       bool
}

// Open opens (or creates) the store in dir with an exclusive lock.
func Open(dir string) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lf, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lf.Close()
		return nil, ErrLocked
	}
	db := &DB{dir: dir, lock: lf, CompactBytes: DefaultCompactBytes}
	if err := db.load(); err != nil {
		lf.Close()
		return nil, err
	}
	w, err := os.OpenFile(filepath.Join(dir, walFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		lf.Close()
		return nil, err
	}
	db.wal = w
	return db, nil
}

// OpenReadOnly loads the store without locking it. Writes are rejected.
// It is safe to use while another process holds the store open.
func OpenReadOnly(dir string) (*DB, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	db := &DB{dir: dir, readOnly: true}
	if err := db.load(); err != nil {
		return nil, err
	}
	return db, nil
}

// Dir returns the data directory.
func (db *DB) Dir() string { return db.dir }

func (db *DB) load() error {
	db.tables = map[string]map[string]json.RawMessage{}
	b, err := os.ReadFile(filepath.Join(db.dir, snapshotFile))
	switch {
	case err == nil:
		var s snapshot
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("store: corrupt snapshot: %w", err)
		}
		if s.Version != 1 {
			return fmt.Errorf("store: unsupported snapshot version %d", s.Version)
		}
		db.seq = s.Seq
		if s.Tables != nil {
			db.tables = s.Tables
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return err
	}
	return db.replay()
}

func (db *DB) replay() error {
	path := filepath.Join(db.dir, walFile)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	var off int64
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return db.truncateTail(path, off)
		}
		n := binary.BigEndian.Uint32(hdr[0:4])
		sum := binary.BigEndian.Uint32(hdr[4:8])
		if n == 0 || n > maxRecord {
			return db.truncateTail(path, off)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return db.truncateTail(path, off)
		}
		if crc32.Checksum(payload, crcTable) != sum {
			return db.truncateTail(path, off)
		}
		var rec walRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			return db.truncateTail(path, off)
		}
		if rec.S > db.seq {
			db.apply(rec)
		}
		off += int64(8 + n)
	}
	db.walSize = off
	return nil
}

func (db *DB) truncateTail(path string, off int64) error {
	db.walSize = off
	if db.readOnly {
		return nil
	}
	if err := os.Truncate(path, off); err != nil {
		return fmt.Errorf("store: truncate torn WAL tail: %w", err)
	}
	return nil
}

func (db *DB) apply(rec walRecord) {
	for _, op := range rec.R {
		t := db.tables[op.T]
		if op.D {
			if t != nil {
				delete(t, op.I)
			}
			continue
		}
		if t == nil {
			t = map[string]json.RawMessage{}
			db.tables[op.T] = t
		}
		t[op.I] = op.V
	}
	db.seq = rec.S
}

// Close flushes and releases the store.
func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil
	}
	db.closed = true
	var err error
	if db.wal != nil {
		err = db.wal.Close()
	}
	if db.lock != nil {
		syscall.Flock(int(db.lock.Fd()), syscall.LOCK_UN)
		db.lock.Close()
	}
	return err
}

// View runs fn in a read-only transaction.
func (db *DB) View(fn func(tx *Tx) error) error {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return fn(&Tx{db: db})
}

// Update runs fn in a read-write transaction. If fn returns nil, all writes
// are committed atomically and durably; otherwise they are discarded.
// Keep fn short: it blocks all other readers and writers.
func (db *DB) Update(fn func(tx *Tx) error) error {
	if db.readOnly {
		return ErrReadOnly
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return errors.New("store: closed")
	}
	tx := &Tx{db: db, writable: true, pending: map[string]map[string]*json.RawMessage{}}
	if err := fn(tx); err != nil {
		return err
	}
	if len(tx.ops) == 0 {
		return nil
	}
	rec := walRecord{S: db.seq + 1, R: tx.ops}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// The reader rejects larger records, and the length header is 32 bits.
	if len(payload) == 0 || len(payload) > maxRecord {
		return fmt.Errorf("store: transaction of %d bytes exceeds the limit of %d bytes", len(payload), maxRecord)
	}
	buf := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[4:8], crc32.Checksum(payload, crcTable))
	copy(buf[8:], payload)
	if _, err := db.wal.Write(buf); err != nil {
		return fmt.Errorf("store: WAL write: %w", err)
	}
	if err := db.wal.Sync(); err != nil {
		return fmt.Errorf("store: WAL fsync: %w", err)
	}
	db.walSize += int64(len(buf))
	db.apply(rec)
	if db.CompactBytes > 0 && db.walSize > db.CompactBytes {
		if err := db.compactLocked(); err != nil {
			return fmt.Errorf("store: compaction: %w", err)
		}
	}
	return nil
}

// Compact writes a snapshot and truncates the WAL.
func (db *DB) Compact() error {
	if db.readOnly {
		return ErrReadOnly
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.compactLocked()
}

func (db *DB) compactLocked() error {
	tmp := filepath.Join(db.dir, snapshotFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	if err := json.NewEncoder(bw).Encode(snapshot{Version: 1, Seq: db.seq, Tables: db.tables}); err != nil {
		f.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(db.dir, snapshotFile)); err != nil {
		return err
	}
	if err := syncDir(db.dir); err != nil {
		return err
	}
	if err := db.wal.Truncate(0); err != nil {
		return err
	}
	if err := db.wal.Sync(); err != nil {
		return err
	}
	db.walSize = 0
	return nil
}

// WriteSnapshot writes a consistent JSON snapshot of the whole store to w.
func (db *DB) WriteSnapshot(w io.Writer) error {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return json.NewEncoder(w).Encode(snapshot{Version: 1, Seq: db.seq, Tables: db.tables})
}

// RestoreSnapshot replaces the store in dir with the snapshot read from r.
// The directory must not be in use.
func RestoreSnapshot(dir string, r io.Reader) error {
	var s snapshot
	if err := json.NewDecoder(r).Decode(&s); err != nil {
		return fmt.Errorf("store: invalid snapshot: %w", err)
	}
	if s.Version != 1 {
		return fmt.Errorf("store: unsupported snapshot version %d", s.Version)
	}
	db, err := Open(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	db.mu.Lock()
	defer db.mu.Unlock()
	db.seq = s.Seq
	db.tables = s.Tables
	if db.tables == nil {
		db.tables = map[string]map[string]json.RawMessage{}
	}
	return db.compactLocked()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Tx is a transaction. Writes are buffered until commit and visible to reads
// in the same transaction.
type Tx struct {
	db       *DB
	writable bool
	pending  map[string]map[string]*json.RawMessage // nil value = deleted
	ops      []walOp
}

// Get decodes the document table/id into v. It reports whether it existed.
func (tx *Tx) Get(table, id string, v any) (bool, error) {
	raw, ok := tx.raw(table, id)
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, v)
}

// Has reports whether table/id exists.
func (tx *Tx) Has(table, id string) bool {
	_, ok := tx.raw(table, id)
	return ok
}

func (tx *Tx) raw(table, id string) (json.RawMessage, bool) {
	if p, ok := tx.pending[table]; ok {
		if v, ok := p[id]; ok {
			if v == nil {
				return nil, false
			}
			return *v, true
		}
	}
	v, ok := tx.db.tables[table][id]
	return v, ok
}

// Put stores v as table/id.
func (tx *Tx) Put(table, id string, v any) error {
	if !tx.writable {
		return ErrReadOnly
	}
	if table == "" || id == "" {
		return errors.New("store: empty table or id")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw := json.RawMessage(b)
	if tx.pending[table] == nil {
		tx.pending[table] = map[string]*json.RawMessage{}
	}
	tx.pending[table][id] = &raw
	tx.ops = append(tx.ops, walOp{T: table, I: id, V: raw})
	return nil
}

// Delete removes table/id.
func (tx *Tx) Delete(table, id string) error {
	if !tx.writable {
		return ErrReadOnly
	}
	if tx.pending[table] == nil {
		tx.pending[table] = map[string]*json.RawMessage{}
	}
	tx.pending[table][id] = nil
	tx.ops = append(tx.ops, walOp{T: table, I: id, D: true})
	return nil
}

// ForEach calls fn for every document in table (unordered). Returning
// ErrStop ends the iteration without error.
func (tx *Tx) ForEach(table string, fn func(id string, raw json.RawMessage) error) error {
	p := tx.pending[table]
	for id, raw := range tx.db.tables[table] {
		if p != nil {
			if _, shadowed := p[id]; shadowed {
				continue
			}
		}
		if err := fn(id, raw); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	for id, raw := range p {
		if raw == nil {
			continue
		}
		if err := fn(id, *raw); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

// Count returns the number of documents in table.
func (tx *Tx) Count(table string) int {
	n := 0
	tx.ForEach(table, func(string, json.RawMessage) error { n++; return nil })
	return n
}

// ErrStop ends a ForEach iteration early.
var ErrStop = errors.New("stop")

// Get is a typed helper around Tx.Get.
func Get[T any](tx *Tx, table, id string) (T, bool, error) {
	var v T
	ok, err := tx.Get(table, id, &v)
	return v, ok, err
}

// All returns every document of table decoded as T, optionally filtered.
func All[T any](tx *Tx, table string, keep func(*T) bool) ([]T, error) {
	var out []T
	err := tx.ForEach(table, func(_ string, raw json.RawMessage) error {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		if keep == nil || keep(&v) {
			out = append(out, v)
		}
		return nil
	})
	return out, err
}
