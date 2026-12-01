package evtx

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
)

func (e *Element) XML() string {
	var sb strings.Builder
	writeXML(&sb, e)
	return sb.String()
}

func writeXML(sb *strings.Builder, n Node) {
	switch x := n.(type) {
	case *Element:
		sb.WriteByte('<')
		sb.WriteString(x.Name)
		for _, a := range x.Attrs {
			sb.WriteByte(' ')
			sb.WriteString(a.Name)
			sb.WriteString(`="`)
			for _, v := range a.Value {
				writeValueXML(sb, v, attrEscaper)
			}
			sb.WriteByte('"')
		}
		if len(x.Children) == 0 {
			sb.WriteString("/>")
			return
		}
		sb.WriteByte('>')
		for _, c := range x.Children {
			writeXML(sb, c)
		}
		sb.WriteString("</")
		sb.WriteString(x.Name)
		sb.WriteByte('>')
	case *CDATA:
		sb.WriteString("<![CDATA[")
		sb.WriteString(x.Value)
		sb.WriteString("]]>")
	case *PI:
		sb.WriteString("<?")
		sb.WriteString(x.Target)
		if x.Data != "" {
			sb.WriteByte(' ')
			sb.WriteString(x.Data)
		}
		sb.WriteString("?>")
	default:
		writeValueXML(sb, n, textEscaper)
	}
}

func writeValueXML(sb *strings.Builder, n Node, esc *strings.Replacer) {
	switch x := n.(type) {
	case *Text:
		sb.WriteString(esc.Replace(x.Value))
	case *ValueNode:
		sb.WriteString(esc.Replace(x.Value.String()))
	case *CharRef:
		sb.WriteString("&#")
		sb.WriteString(strconv.Itoa(int(x.Value)))
		sb.WriteByte(';')
	case *EntityRef:
		sb.WriteByte('&')
		sb.WriteString(x.Name)
		sb.WriteByte(';')
	case *CDATA:
		sb.WriteString(esc.Replace(x.Value))
	}
}

func (e *Element) Child(name string) *Element {
	if e == nil {
		return nil
	}
	for _, c := range e.Children {
		if el, ok := c.(*Element); ok && el.Name == name {
			return el
		}
	}
	return nil
}

func (e *Element) Elements() []*Element {
	if e == nil {
		return nil
	}
	var out []*Element
	for _, c := range e.Children {
		if el, ok := c.(*Element); ok {
			out = append(out, el)
		}
	}
	return out
}

func (e *Element) Attr(name string) (string, bool) {
	if e == nil {
		return "", false
	}
	for _, a := range e.Attrs {
		if a.Name == name {
			return nodesText(a.Value), true
		}
	}
	return "", false
}

func (e *Element) Text() string {
	if e == nil {
		return ""
	}
	return nodesText(e.Children)
}

func (e *Element) Value() any {
	if e == nil {
		return nil
	}
	if len(e.Children) == 1 {
		if vn, ok := e.Children[0].(*ValueNode); ok {
			return vn.Value.JSON()
		}
	}
	return e.Text()
}

var entities = map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'"}

func nodesText(nodes []Node) string {
	var sb strings.Builder
	for _, n := range nodes {
		switch x := n.(type) {
		case *Text:
			sb.WriteString(x.Value)
		case *ValueNode:
			sb.WriteString(x.Value.String())
		case *CDATA:
			sb.WriteString(x.Value)
		case *CharRef:
			sb.WriteRune(rune(x.Value))
		case *EntityRef:
			if s, ok := entities[x.Name]; ok {
				sb.WriteString(s)
			} else {
				sb.WriteString("&" + x.Name + ";")
			}
		}
	}
	return sb.String()
}

type OrderedMap struct {
	keys []string
	vals map[string]any
}

func NewOrderedMap() *OrderedMap { return &OrderedMap{vals: map[string]any{}} }

func (m *OrderedMap) Set(k string, v any) {
	if _, ok := m.vals[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[k] = v
}

func (m *OrderedMap) Get(k string) (any, bool) { v, ok := m.vals[k]; return v, ok }

func (m *OrderedMap) Keys() []string { return m.keys }

func (m *OrderedMap) Len() int { return len(m.keys) }

func (m *OrderedMap) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range m.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeNoEscape(&buf, k); err != nil {
			return nil, err
		}
		buf.WriteByte(':')
		if err := encodeNoEscape(&buf, m.vals[k]); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func encodeNoEscape(buf *bytes.Buffer, v any) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	buf.Truncate(buf.Len() - 1)
	return nil
}

func (e *Element) ToJSON() any {
	elems := e.Elements()
	if len(e.Attrs) == 0 && len(elems) == 0 {
		return e.Value()
	}
	m := NewOrderedMap()
	if len(e.Attrs) > 0 {
		attrs := NewOrderedMap()
		for _, a := range e.Attrs {
			attrs.Set(a.Name, attrJSON(a))
		}
		m.Set("#attributes", attrs)
	}
	addChildren(m, elems)
	if t := strings.TrimSpace(e.Text()); t != "" {
		m.Set("#text", e.Value())
	}
	return m
}

func attrJSON(a Attr) any {
	if len(a.Value) == 1 {
		if vn, ok := a.Value[0].(*ValueNode); ok {
			return vn.Value.JSON()
		}
	}
	return nodesText(a.Value)
}

func addChildren(m *OrderedMap, elems []*Element) {
	for _, c := range elems {
		v := c.ToJSON()
		if prev, ok := m.Get(c.Name); ok {
			if list, isList := prev.([]any); isList {
				m.Set(c.Name, append(list, v))
			} else {
				m.Set(c.Name, []any{prev, v})
			}
			continue
		}
		m.Set(c.Name, v)
	}
}

func EventDataJSON(e *Element) *OrderedMap {
	m := NewOrderedMap()
	if e == nil {
		return m
	}
	var unnamed []any
	var others []*Element
	for _, c := range e.Elements() {
		if c.Name == "Data" {
			if name, ok := c.Attr("Name"); ok && name != "" {
				m.Set(name, c.Value())
				continue
			}
			unnamed = append(unnamed, c.Value())
			continue
		}
		others = append(others, c)
	}
	if len(unnamed) > 0 {
		m.Set("Data", unnamed)
	}
	addChildren(m, others)
	return m
}
