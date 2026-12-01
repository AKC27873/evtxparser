package evtx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

const (
	fileHeaderBlockSize = 4096
	chunkSize           = 65536
	chunkHeaderSize     = 512
	recordHeaderSize    = 24
	recordMagic         = 0x00002a2a
)

var (
	fileMagic  = []byte("ElfFile\x00")
	chunkMagic = []byte("ElfChnk\x00")
)

const (
	FlagDirty = 0x1
	FlagFull  = 0x2
)

type FileHeader struct {
	FirstChunk   uint64
	LastChunk    uint64
	NextRecordID uint64
	MinorVersion uint16
	MajorVersion uint16
	ChunkCount   uint16
	Flags        uint32
}

type Record struct {
	ID      uint64
	Written time.Time
	Root    *Element
	Err     error
}

type File struct {
	r      io.ReaderAt
	closer io.Closer
	size   int64
	Header FileHeader
}

type chunkRef struct {
	offset      int64
	firstRecord uint64
}

func Open(path string) (*File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := fh.Stat()
	if err != nil {
		fh.Close()
		return nil, err
	}
	if st.IsDir() {
		fh.Close()
		return nil, fmt.Errorf("%s is a directory", path)
	}
	f, err := NewFile(fh, st.Size())
	if err != nil {
		fh.Close()
		return nil, err
	}
	f.closer = fh
	return f, nil
}

func NewFile(r io.ReaderAt, size int64) (*File, error) {
	hdr := make([]byte, 128)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("reading file header: %w", err)
	}
	if !bytes.Equal(hdr[:8], fileMagic) {
		return nil, errors.New("not an EVTX file (missing \"ElfFile\" signature)")
	}
	f := &File{r: r, size: size}
	f.Header = FileHeader{
		FirstChunk:   le64(hdr, 8),
		LastChunk:    le64(hdr, 16),
		NextRecordID: le64(hdr, 24),
		MinorVersion: le16(hdr, 36),
		MajorVersion: le16(hdr, 38),
		ChunkCount:   le16(hdr, 42),
		Flags:        le32(hdr, 120),
	}
	return f, nil
}

func (f *File) Close() error {
	if f.closer != nil {
		return f.closer.Close()
	}
	return nil
}

func (f *File) chunks() ([]chunkRef, []string) {
	var refs []chunkRef
	var warnings []string
	hdr := make([]byte, 128)
	for off := int64(fileHeaderBlockSize); off+chunkHeaderSize <= f.size; off += chunkSize {
		if _, err := f.r.ReadAt(hdr, off); err != nil {
			warnings = append(warnings, fmt.Sprintf("chunk at offset %d: %v", off, err))
			break
		}
		if !bytes.Equal(hdr[:8], chunkMagic) {

			full := make([]byte, chunkSize)
			n, _ := f.r.ReadAt(full, off)
			if !allZero(full[:n]) {
				warnings = append(warnings, fmt.Sprintf("chunk %d (file offset %d): damaged chunk header, chunk skipped", (off-fileHeaderBlockSize)/chunkSize, off))
			}
			continue
		}
		refs = append(refs, chunkRef{offset: off, firstRecord: le64(hdr, 8)})
	}
	sort.SliceStable(refs, func(i, j int) bool { return refs[i].firstRecord < refs[j].firstRecord })
	return refs, warnings
}

func (f *File) loadChunk(ref chunkRef) (*chunk, error) {
	data := make([]byte, chunkSize)
	n, err := f.r.ReadAt(data, ref.offset)
	if err != nil && !(errors.Is(err, io.EOF) && n >= chunkHeaderSize) {
		return nil, err
	}
	return newChunk(data[:n]), nil
}

func (f *File) CountRecords() (int, error) {
	refs, _ := f.chunks()
	total := 0
	for _, ref := range refs {
		c, err := f.loadChunk(ref)
		if err != nil {
			return total, err
		}
		total += len(c.recordOffsets())
	}
	return total, nil
}

func (f *File) Walk(fn func(*Record) error) (warnings []string, err error) {
	refs, warnings := f.chunks()
	for _, ref := range refs {
		c, err := f.loadChunk(ref)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("chunk at offset %d: %v", ref.offset, err))
			continue
		}
		for _, slot := range c.recordOffsets() {
			if err := fn(c.parseRecord(slot)); err != nil {
				return warnings, err
			}
		}
	}
	return warnings, nil
}

type recordSlot struct {
	off int
	err error
}

func (c *chunk) recordOffsets() []recordSlot {
	d := c.data
	firstID, lastID := le64(d, 24), le64(d, 32)
	lastOff := int(le32(d, 44))
	liveEnd := int(le32(d, 48))
	if liveEnd > len(d) || liveEnd < chunkHeaderSize {
		liveEnd = len(d)
	}

	var slots []recordSlot
	off := chunkHeaderSize
	for off < liveEnd {
		end, id, err := c.recordAt(off, false)
		if err == nil {
			slots = append(slots, recordSlot{off: off})
			if id == lastID {
				break
			}
			off = end
			continue
		}
		next := c.findLiveRecord(off+1, min(liveEnd, lastOff+4), liveEnd, firstID, lastID)

		blank := off+4 > len(d) || le32(d, off) == 0
		if next < 0 && blank {
			break
		}
		slots = append(slots, recordSlot{off: off, err: err})
		if next < 0 {
			break
		}
		off = next
	}
	return slots
}

func (c *chunk) recordAt(off int, strict bool) (end int, id uint64, err error) {
	d := c.data
	if off+recordHeaderSize > len(d) {
		return 0, 0, fmt.Errorf("record header at chunk offset %d is cut off", off)
	}
	if le32(d, off) != recordMagic {
		return 0, 0, fmt.Errorf("bad record signature at chunk offset %d", off)
	}
	size := int(le32(d, off+4))
	if size < recordHeaderSize+4 {
		return 0, 0, fmt.Errorf("invalid record size %d at chunk offset %d", size, off)
	}
	if off+size > len(d) {
		return 0, 0, fmt.Errorf("record at chunk offset %d runs past the chunk", off)
	}
	if strict && int(le32(d, off+size-4)) != size {
		return 0, 0, fmt.Errorf("record size copy mismatch at chunk offset %d", off)
	}
	return off + size, le64(d, off+8), nil
}

func (c *chunk) findLiveRecord(from, searchEnd, liveEnd int, firstID, lastID uint64) int {
	sig := []byte{0x2a, 0x2a, 0x00, 0x00}
	for from < searchEnd {
		i := bytes.Index(c.data[from:searchEnd], sig)
		if i < 0 {
			return -1
		}
		pos := from + i
		if end, id, err := c.recordAt(pos, true); err == nil && end <= liveEnd && id >= firstID && id <= lastID {
			return pos
		}
		from = pos + 1
	}
	return -1
}

func (c *chunk) parseRecord(slot recordSlot) (rec *Record) {
	off := slot.off
	d := c.data
	if slot.err != nil {
		rec = &Record{Err: slot.err}
		if off+recordHeaderSize <= len(d) && le32(d, off) == recordMagic {
			rec.ID = le64(d, off+8)
			rec.Written = filetime(le64(d, off+16))
		}
		return rec
	}
	size := int(le32(d, off+4))
	rec = &Record{
		ID:      le64(d, off+8),
		Written: filetime(le64(d, off+16)),
	}
	defer func() {
		if p := recover(); p != nil {
			rec.Root = nil
			rec.Err = fmt.Errorf("record %d: %v", rec.ID, p)
		}
	}()
	nodes := c.parseStream(off+recordHeaderSize, off+size-4, false, 0)
	for _, n := range nodes {
		if e, ok := n.(*Element); ok {
			rec.Root = e
			return rec
		}
	}
	rec.Err = fmt.Errorf("record %d: no XML element found", rec.ID)
	return rec
}

func le16(b []byte, off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
func le32(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func le64(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func filetime(ticks uint64) time.Time {
	const epochDiff = 11644473600
	secs := int64(ticks/10_000_000) - epochDiff
	nsec := int64(ticks%10_000_000) * 100
	return time.Unix(secs, nsec).UTC()
}
