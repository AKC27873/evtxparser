package evtx

import (
	"fmt"
	"unicode/utf16"
)

type Node interface{ isNode() }

type Element struct {
	Name     string
	Attrs    []Attr
	Children []Node
	dep      int
}

type Attr struct {
	Name  string
	Value []Node
}

type Text struct{ Value string }

type ValueNode struct{ Value Value }

type CDATA struct{ Value string }

type CharRef struct{ Value uint16 }

type EntityRef struct{ Name string }

type PI struct{ Target, Data string }

type substitution struct {
	id       int
	optional bool
}

func (*Element) isNode()      {}
func (*Text) isNode()         {}
func (*ValueNode) isNode()    {}
func (*CDATA) isNode()        {}
func (*CharRef) isNode()      {}
func (*EntityRef) isNode()    {}
func (*PI) isNode()           {}
func (*substitution) isNode() {}

const (
	tokEOF               = 0x00
	tokOpenStart         = 0x01
	tokCloseStart        = 0x02
	tokCloseEmpty        = 0x03
	tokEndElement        = 0x04
	tokValue             = 0x05
	tokAttribute         = 0x06
	tokCDATA             = 0x07
	tokCharRef           = 0x08
	tokEntityRef         = 0x09
	tokPITarget          = 0x0a
	tokPIData            = 0x0b
	tokTemplateInstance  = 0x0c
	tokNormalSubst       = 0x0d
	tokOptionalSubst     = 0x0e
	tokFragmentHeader    = 0x0f
	tokHasMoreFlag       = 0x40
	maxDepth             = 64
	templateHeaderSize   = 24
	noDependency         = 0xffff
	nameHeaderSize       = 8
	nameTerminatorLength = 2
)

type chunk struct {
	data      []byte
	names     map[uint32]string
	templates map[uint32][]Node
	building  map[uint32]bool
}

func newChunk(data []byte) *chunk {
	return &chunk{
		data:      data,
		names:     make(map[uint32]string),
		templates: make(map[uint32][]Node),
		building:  make(map[uint32]bool),
	}
}

type parseError string

func (e parseError) Error() string { return string(e) }

func fail(format string, args ...any) {
	panic(parseError(fmt.Sprintf(format, args...)))
}

type reader struct {
	c      *chunk
	b      []byte
	pos    int
	end    int
	hasDep bool
	depth  int
}

func (c *chunk) parseStream(start, end int, hasDep bool, depth int) []Node {
	if depth > maxDepth {
		fail("BinXML nested too deeply")
	}
	if start < 0 || end > len(c.data) || start > end {
		fail("BinXML range %d-%d is outside the chunk", start, end)
	}
	r := &reader{c: c, b: c.data, pos: start, end: end, hasDep: hasDep, depth: depth}
	return r.parseContent()
}

func (r *reader) need(n int) {
	if r.pos+n > r.end {
		fail("unexpected end of BinXML at chunk offset %d", r.pos)
	}
}
func (r *reader) u8() byte    { r.need(1); v := r.b[r.pos]; r.pos++; return v }
func (r *reader) u16() uint16 { r.need(2); v := le16(r.b, r.pos); r.pos += 2; return v }
func (r *reader) u32() uint32 { r.need(4); v := le32(r.b, r.pos); r.pos += 4; return v }

func (r *reader) utf16() string {
	n := int(r.u16())
	r.need(n * 2)
	s := decodeUTF16(r.b[r.pos : r.pos+n*2])
	r.pos += n * 2
	return s
}

func (r *reader) name() string {
	off := r.u32()
	s := r.c.nameAt(off)
	if int(off) == r.pos {
		chars := int(le16(r.b, r.pos+6))
		r.pos += nameHeaderSize + 2*chars + nameTerminatorLength
	}
	return s
}

func (c *chunk) nameAt(off uint32) string {
	if s, ok := c.names[off]; ok {
		return s
	}
	o := int(off)
	if o+nameHeaderSize > len(c.data) {
		fail("name offset %d is outside the chunk", off)
	}
	n := int(le16(c.data, o+6))
	if o+nameHeaderSize+2*n > len(c.data) {
		fail("name at offset %d runs past the chunk", off)
	}
	s := decodeUTF16(c.data[o+nameHeaderSize : o+nameHeaderSize+2*n])
	c.names[off] = s
	return s
}

func (r *reader) parseContent() []Node {
	var out []Node
	for r.pos < r.end {
		tok := r.b[r.pos]
		switch tok {
		case tokEOF:
			r.pos++
			return out
		case tokEndElement:
			r.pos++
			return out
		case tokFragmentHeader:
			r.need(4)
			r.pos += 4
		case tokTemplateInstance:
			out = append(out, r.parseTemplateInstance()...)
		case tokOpenStart, tokOpenStart | tokHasMoreFlag:
			out = append(out, r.parseElement())
		case tokPITarget:
			r.pos++
			pi := &PI{Target: r.name()}
			if r.pos < r.end && r.b[r.pos] == tokPIData {
				r.pos++
				pi.Data = r.utf16()
			}
			out = append(out, pi)
		default:
			out = append(out, r.parseValueToken())
		}
	}
	return out
}

func (r *reader) parseValueToken() Node {
	tok := r.u8()
	switch tok {
	case tokValue, tokValue | tokHasMoreFlag:
		typ := r.u8()
		if typ == typeString {
			return &Text{Value: r.utf16()}
		}
		size := fixedSize(typ)
		if size == 0 {
			fail("unsupported value type 0x%02x in value token", typ)
		}
		r.need(size)
		v := r.c.decodeValue(typ, r.pos, size, r.depth)
		r.pos += size
		return &Text{Value: v.String()}
	case tokNormalSubst, tokOptionalSubst:
		id := r.u16()
		r.u8()
		return &substitution{id: int(id), optional: tok == tokOptionalSubst}
	case tokCDATA, tokCDATA | tokHasMoreFlag:
		return &CDATA{Value: r.utf16()}
	case tokCharRef, tokCharRef | tokHasMoreFlag:
		return &CharRef{Value: r.u16()}
	case tokEntityRef, tokEntityRef | tokHasMoreFlag:
		return &EntityRef{Name: r.name()}
	}
	fail("unexpected BinXML token 0x%02x at chunk offset %d", tok, r.pos-1)
	return nil
}

func isAttrValueToken(tok byte) bool {
	switch tok {
	case tokValue, tokValue | tokHasMoreFlag, tokNormalSubst, tokOptionalSubst,
		tokCharRef, tokCharRef | tokHasMoreFlag, tokEntityRef, tokEntityRef | tokHasMoreFlag:
		return true
	}
	return false
}

func (r *reader) parseElement() *Element {
	tok := r.u8()
	el := &Element{dep: -1}
	if r.hasDep {
		if d := r.u16(); d != noDependency {
			el.dep = int(d)
		}
	}
	r.u32()
	el.Name = r.name()
	if tok&tokHasMoreFlag != 0 {
		r.u32()
	}

	for r.pos < r.end && (r.b[r.pos] == tokAttribute || r.b[r.pos] == tokAttribute|tokHasMoreFlag) {
		r.pos++
		a := Attr{Name: r.name()}
		for r.pos < r.end && isAttrValueToken(r.b[r.pos]) {
			a.Value = append(a.Value, r.parseValueToken())
		}
		el.Attrs = append(el.Attrs, a)
	}

	switch t := r.u8(); t {
	case tokCloseStart:
		el.Children = r.parseContent()
	case tokCloseEmpty:
	default:
		fail("expected end of element start for <%s>, got token 0x%02x", el.Name, t)
	}
	return el
}

func (r *reader) parseTemplateInstance() []Node {
	r.u8()
	r.u8()
	r.u32()
	defOff := r.u32()

	if int(defOff) == r.pos {
		r.need(templateHeaderSize)
		size := int(le32(r.b, r.pos+20))
		r.pos += templateHeaderSize
		r.need(size)
		r.pos += size
	}
	tmpl := r.c.template(defOff, r.depth)

	count := int(r.u32())
	if count > 0xffff {
		fail("implausible substitution count %d", count)
	}
	type desc struct {
		size int
		typ  byte
	}
	descs := make([]desc, count)
	for i := range descs {
		descs[i].size = int(r.u16())
		descs[i].typ = r.u8()
		r.u8()
	}
	values := make([]Value, count)
	for i, d := range descs {
		r.need(d.size)
		values[i] = r.c.decodeValue(d.typ, r.pos, d.size, r.depth)
		r.pos += d.size
	}
	return resolve(tmpl, values, true)
}

func (c *chunk) template(defOff uint32, depth int) []Node {
	if t, ok := c.templates[defOff]; ok {
		return t
	}
	if c.building[defOff] {
		fail("template at offset %d refers to itself", defOff)
	}
	c.building[defOff] = true
	defer delete(c.building, defOff)

	o := int(defOff)
	if o+templateHeaderSize > len(c.data) {
		fail("template offset %d is outside the chunk", defOff)
	}
	size := int(le32(c.data, o+20))
	start := o + templateHeaderSize
	if start+size > len(c.data) {
		fail("template at offset %d runs past the chunk", defOff)
	}
	nodes := c.parseStream(start, start+size, true, depth+1)
	c.templates[defOff] = nodes
	return nodes
}

func resolve(nodes []Node, values []Value, top bool) []Node {
	var out []Node
	for _, n := range nodes {
		switch x := n.(type) {
		case *Element:
			if !top && x.dep >= 0 && x.dep < len(values) && values[x.dep].Type == typeNull {
				continue
			}
			out = append(out, resolveElement(x, values)...)
		case *substitution:
			if x.id >= len(values) {
				continue
			}
			v := values[x.id]
			switch {
			case v.Type == typeBinXML:
				out = append(out, v.frag...)
			case v.Type == typeNull:
			case x.optional && v.IsEmpty():
			default:
				out = append(out, &ValueNode{Value: v})
			}
		default:
			out = append(out, n)
		}
	}
	return out
}

func resolveElement(t *Element, values []Value) []Node {
	el := &Element{Name: t.Name, dep: -1}
	for _, a := range t.Attrs {
		v := resolve(a.Value, values, false)
		if len(v) == 0 {
			continue
		}
		el.Attrs = append(el.Attrs, Attr{Name: a.Name, Value: v})
	}
	el.Children = resolve(t.Children, values, false)

	for i, c := range el.Children {
		vn, ok := c.(*ValueNode)
		if !ok || !vn.Value.IsArray() {
			continue
		}
		var copies []Node
		for _, item := range vn.Value.items {
			cp := *el
			cp.Children = append([]Node(nil), el.Children...)
			cp.Children[i] = &ValueNode{Value: item}
			copies = append(copies, &cp)
		}
		return copies
	}
	return []Node{el}
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le16(b, i*2)
	}

	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}
