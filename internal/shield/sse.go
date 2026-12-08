package shield

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"sync/atomic"
	"time"
)

// sseReader relays a server-sent event stream and restores the tokens in the
// text of each event. Events without a bracket pass through untouched; the
// others are decoded, and only the end of a text that may be the start of a
// token waits for the next event.
type sseReader struct {
	src   *bufio.Reader
	body  io.Closer
	m     *Mapper
	out   bytes.Buffer
	err   error
	text  map[int64]*streamRestorer    // by choice
	tools map[[2]int64]*streamRestorer // by choice and tool call
	last  map[string]any               // latest event, model for a final one
	spent *atomic.Int64                // nanoseconds spent on the events
}

func newSSEReader(body io.ReadCloser, m *Mapper, spent *atomic.Int64) *sseReader {
	return &sseReader{
		src:   bufio.NewReaderSize(body, 32<<10),
		body:  body,
		m:     m,
		spent: spent,
		text:  map[int64]*streamRestorer{},
		tools: map[[2]int64]*streamRestorer{},
	}
}

func (r *sseReader) Close() error { return r.body.Close() }

func (r *sseReader) Read(p []byte) (int, error) {
	for r.out.Len() == 0 && r.err == nil {
		line, err := r.src.ReadBytes('\n')
		if len(line) > 0 {
			r.line(line)
		}
		if err != nil {
			r.leftovers()
			r.err = err
		}
	}
	if r.out.Len() > 0 {
		return r.out.Read(p)
	}
	return 0, r.err
}

func (r *sseReader) holding() bool {
	for _, t := range r.text {
		if t.pending != "" {
			return true
		}
	}
	for _, t := range r.tools {
		if t.pending != "" {
			return true
		}
	}
	return false
}

func (r *sseReader) line(line []byte) {
	if r.spent != nil {
		begin := time.Now()
		defer func() { r.spent.Add(int64(time.Since(begin))) }()
	}
	data := bytes.TrimRight(line, "\r\n")
	if !bytes.HasPrefix(data, []byte("data:")) {
		r.out.Write(line)
		return
	}
	payload := bytes.TrimSpace(data[5:])
	if bytes.Equal(payload, []byte("[DONE]")) {
		r.leftovers()
		r.out.Write(line)
		return
	}
	if !r.holding() && bytes.IndexByte(payload, '[') < 0 {
		r.out.Write(line)
		return
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		r.out.Write(line)
		return
	}
	r.last = doc
	if _, ok := doc["choices"]; !ok {
		// Not a chat completion chunk (Responses or Messages API): restore
		// every string of the event. A token split across two such events
		// is not rejoined.
		restoreTree(doc, r.m)
		r.emit(doc, line[len(data):])
		return
	}
	choices, _ := doc["choices"].([]any)
	for _, c := range choices {
		choice, ok := c.(map[string]any)
		if !ok {
			continue
		}
		idx := number(choice["index"])
		done := choice["finish_reason"] != nil
		if text, ok := choice["text"].(string); ok { // /completions
			choice["text"] = r.feed(idx, text, done)
		}
		delta, _ := choice["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		if text, ok := delta["content"].(string); ok {
			delta["content"] = r.feed(idx, text, done)
		} else if done {
			if rest := r.feed(idx, "", true); rest != "" {
				delta["content"] = rest
			}
		}
		calls, _ := delta["tool_calls"].([]any)
		seen := map[int64]bool{}
		for _, t := range calls {
			call, ok := t.(map[string]any)
			if !ok {
				continue
			}
			fn, _ := call["function"].(map[string]any)
			args, ok := fn["arguments"].(string)
			if !ok {
				continue
			}
			ti := number(call["index"])
			seen[ti] = true
			tr := r.tool(idx, ti)
			args = tr.Feed(args)
			if done {
				args += tr.Flush()
			}
			fn["arguments"] = args
		}
		if done {
			for key, tr := range r.tools {
				if key[0] != idx || seen[key[1]] || tr.pending == "" {
					continue
				}
				calls = append(calls, map[string]any{
					"index":    key[1],
					"function": map[string]any{"arguments": tr.Flush()},
				})
				delta["tool_calls"] = calls
			}
		}
	}
	r.emit(doc, line[len(data):])
}

func (r *sseReader) feed(idx int64, text string, done bool) string {
	t := r.text[idx]
	if t == nil {
		t = &streamRestorer{m: r.m}
		r.text[idx] = t
	}
	text = t.Feed(text)
	if done {
		text += t.Flush()
	}
	return text
}

func (r *sseReader) tool(choice, index int64) *streamRestorer {
	key := [2]int64{choice, index}
	t := r.tools[key]
	if t == nil {
		t = &streamRestorer{m: r.m}
		r.tools[key] = t
	}
	return t
}

// leftovers sends, in one extra event, any text still held back when the
// stream ends without a finish_reason.
func (r *sseReader) leftovers() {
	var choices []any
	var ids []int64
	for idx, t := range r.text {
		if t.pending != "" {
			ids = append(ids, idx)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, idx := range ids {
		choices = append(choices, map[string]any{
			"index":         idx,
			"delta":         map[string]any{"content": r.text[idx].Flush()},
			"finish_reason": nil,
		})
	}
	for key, t := range r.tools {
		if t.pending == "" {
			continue
		}
		choices = append(choices, map[string]any{
			"index": key[0],
			"delta": map[string]any{"tool_calls": []any{map[string]any{
				"index":    key[1],
				"function": map[string]any{"arguments": t.Flush()},
			}}},
			"finish_reason": nil,
		})
	}
	if len(choices) == 0 {
		return
	}
	doc := map[string]any{"object": "chat.completion.chunk", "choices": choices}
	for _, k := range []string{"id", "object", "created", "model"} {
		if v, ok := r.last[k]; ok {
			doc[k] = v
		}
	}
	r.emit(doc, []byte("\n\n"))
}

func (r *sseReader) emit(doc map[string]any, eol []byte) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(doc) != nil {
		return
	}
	r.out.WriteString("data: ")
	r.out.Write(bytes.TrimRight(b.Bytes(), "\n"))
	r.out.Write(eol)
}

func number(v any) int64 {
	if n, ok := v.(json.Number); ok {
		i, _ := n.Int64()
		return i
	}
	return 0
}
