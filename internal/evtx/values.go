package evtx

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	typeNull       = 0x00
	typeString     = 0x01
	typeAnsiString = 0x02
	typeInt8       = 0x03
	typeUInt8      = 0x04
	typeInt16      = 0x05
	typeUInt16     = 0x06
	typeInt32      = 0x07
	typeUInt32     = 0x08
	typeInt64      = 0x09
	typeUInt64     = 0x0a
	typeReal32     = 0x0b
	typeReal64     = 0x0c
	typeBool       = 0x0d
	typeBinary     = 0x0e
	typeGUID       = 0x0f
	typeSizeT      = 0x10
	typeFileTime   = 0x11
	typeSysTime    = 0x12
	typeSID        = 0x13
	typeHexInt32   = 0x14
	typeHexInt64   = 0x15
	typeEvtHandle  = 0x20
	typeBinXML     = 0x21
	typeEvtXML     = 0x23
	typeArrayFlag  = 0x80
)

const TimeFormat = "2006-01-02T15:04:05.0000000Z"

type Value struct {
	Type  byte
	text  string
	json  any
	items []Value
	frag  []Node
	empty bool
}

func (v Value) String() string {
	if v.IsArray() {
		parts := make([]string, len(v.items))
		for i, it := range v.items {
			parts[i] = it.text
		}
		return strings.Join(parts, ", ")
	}
	return v.text
}

func (v Value) JSON() any {
	if v.IsArray() {
		out := make([]any, len(v.items))
		for i, it := range v.items {
			out[i] = it.JSON()
		}
		return out
	}
	if v.json != nil {
		return v.json
	}
	return v.text
}

func (v Value) IsArray() bool { return v.Type&typeArrayFlag != 0 }

func (v Value) IsEmpty() bool {
	return v.Type == typeNull || v.empty || (v.IsArray() && len(v.items) == 0)
}

func fixedSize(typ byte) int {
	switch typ {
	case typeInt8, typeUInt8:
		return 1
	case typeInt16, typeUInt16:
		return 2
	case typeInt32, typeUInt32, typeReal32, typeBool, typeHexInt32:
		return 4
	case typeInt64, typeUInt64, typeReal64, typeFileTime, typeHexInt64:
		return 8
	case typeGUID, typeSysTime:
		return 16
	}
	return 0
}

func (c *chunk) decodeValue(typ byte, off, size, depth int) Value {
	b := c.data[off : off+size]
	if typ&typeArrayFlag != 0 {
		return decodeArray(typ, b)
	}
	switch typ {
	case typeNull:
		return Value{Type: typ, empty: true}
	case typeBinXML:
		v := Value{Type: typ}
		if size > 0 {
			v.frag = c.parseStream(off, off+size, false, depth+1)
		}
		v.empty = len(v.frag) == 0
		if v.empty {
			v.Type = typeNull
		}
		return v
	}
	return decodeScalar(typ, b)
}

func decodeScalar(typ byte, b []byte) Value {
	v := Value{Type: typ}
	if want := fixedSize(typ); want != 0 && len(b) < want {
		if len(b) == 0 {
			v.empty = true
			return v
		}
		fail("value of type 0x%02x needs %d bytes, has %d", typ, want, len(b))
	}
	le := binary.LittleEndian
	switch typ {
	case typeString:
		v.text = decodeUTF16(b)
	case typeAnsiString:
		v.text = strings.TrimRight(latin1(b), "\x00")
	case typeInt8:
		n := int8(b[0])
		v.text, v.json = strconv.Itoa(int(n)), int64(n)
	case typeUInt8:
		v.text, v.json = strconv.Itoa(int(b[0])), uint64(b[0])
	case typeInt16:
		n := int16(le.Uint16(b))
		v.text, v.json = strconv.Itoa(int(n)), int64(n)
	case typeUInt16:
		n := le.Uint16(b)
		v.text, v.json = strconv.Itoa(int(n)), uint64(n)
	case typeInt32:
		n := int32(le.Uint32(b))
		v.text, v.json = strconv.FormatInt(int64(n), 10), int64(n)
	case typeUInt32:
		n := le.Uint32(b)
		v.text, v.json = strconv.FormatUint(uint64(n), 10), uint64(n)
	case typeInt64:
		n := int64(le.Uint64(b))
		v.text, v.json = strconv.FormatInt(n, 10), n
	case typeUInt64:
		n := le.Uint64(b)
		v.text, v.json = strconv.FormatUint(n, 10), n
	case typeReal32:
		f := float64(math.Float32frombits(le.Uint32(b)))
		v.text = strconv.FormatFloat(f, 'g', -1, 32)
		v.json = jsonFloat(f, v.text)
	case typeReal64:
		f := math.Float64frombits(le.Uint64(b))
		v.text = strconv.FormatFloat(f, 'g', -1, 64)
		v.json = jsonFloat(f, v.text)
	case typeBool:

		switch n := int32(le.Uint32(b)); n {
		case 0, 1:
			v.text, v.json = strconv.FormatBool(n == 1), n == 1
		default:
			v.text, v.json = strconv.FormatInt(int64(n), 10), int64(n)
		}
	case typeBinary, typeEvtHandle, typeEvtXML:
		v.text = strings.ToUpper(fmt.Sprintf("%x", b))
	case typeGUID:
		v.text = formatGUID(b)
	case typeSizeT:
		switch len(b) {
		case 4:
			v.text = fmt.Sprintf("0x%x", le.Uint32(b))
		case 8:
			v.text = fmt.Sprintf("0x%x", le.Uint64(b))
		default:
			v.text = fmt.Sprintf("%x", b)
		}
	case typeFileTime:
		v.text = filetime(le.Uint64(b)).Format(TimeFormat)
	case typeSysTime:
		v.text = systemtime(b)
	case typeSID:
		v.text = formatSID(b)
	case typeHexInt32:
		v.text = fmt.Sprintf("0x%x", le.Uint32(b))
	case typeHexInt64:
		v.text = fmt.Sprintf("0x%x", le.Uint64(b))
	default:
		v.text = strings.ToUpper(fmt.Sprintf("%x", b))
	}
	v.empty = len(b) == 0
	return v
}

func decodeArray(typ byte, b []byte) Value {
	v := Value{Type: typ}
	base := typ &^ typeArrayFlag
	switch base {
	case typeString:
		s := decodeUTF16(b)
		if s != "" {
			for _, part := range strings.Split(s, "\x00") {
				v.items = append(v.items, Value{Type: typeString, text: part})
			}
		}
	case typeAnsiString:
		s := strings.TrimRight(latin1(b), "\x00")
		if s != "" {
			for _, part := range strings.Split(s, "\x00") {
				v.items = append(v.items, Value{Type: typeAnsiString, text: part})
			}
		}
	case typeSID:
		for len(b) >= 8 {
			n := 8 + 4*int(b[1])
			if n > len(b) {
				break
			}
			v.items = append(v.items, decodeScalar(typeSID, b[:n]))
			b = b[n:]
		}
	default:
		size := fixedSize(base)
		if base == typeSizeT {
			size = 8
		}
		if size == 0 {

			v.items = []Value{decodeScalar(typeBinary, b)}
			break
		}
		for len(b) >= size {
			v.items = append(v.items, decodeScalar(base, b[:size]))
			b = b[size:]
		}
	}
	return v
}

func jsonFloat(f float64, text string) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return text
	}
	return f
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func formatGUID(b []byte) string {
	le := binary.LittleEndian
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		le.Uint32(b[0:]), le.Uint16(b[4:]), le.Uint16(b[6:]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func formatSID(b []byte) string {
	if len(b) < 8 {
		return strings.ToUpper(fmt.Sprintf("%x", b))
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", b[0], auth)
	n := int(b[1])
	for i := 0; i < n && 8+4*i+4 <= len(b); i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String()
}

func systemtime(b []byte) string {
	le := binary.LittleEndian
	t := time.Date(int(le.Uint16(b[0:])), time.Month(le.Uint16(b[2:])), int(le.Uint16(b[6:])),
		int(le.Uint16(b[8:])), int(le.Uint16(b[10:])), int(le.Uint16(b[12:])),
		int(le.Uint16(b[14:]))*int(time.Millisecond), time.UTC)
	return t.Format(TimeFormat)
}
