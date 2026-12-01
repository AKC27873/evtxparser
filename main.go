package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/AKC27873/evtxparser/internal/evtx"
)

const version = "1.0.0"

type options struct {
	input   string
	output  string
	quiet   bool
	noRaw   bool
	version bool
}

type job struct {
	in, out string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	var o options
	fl := flag.NewFlagSet("evtxparser", flag.ContinueOnError)
	fl.StringVar(&o.input, "i", "", "")
	fl.StringVar(&o.input, "input", "", "")
	fl.StringVar(&o.output, "o", "", "")
	fl.StringVar(&o.output, "output", "", "")
	fl.BoolVar(&o.quiet, "q", false, "")
	fl.BoolVar(&o.quiet, "quiet", false, "")
	fl.BoolVar(&o.noRaw, "no-raw", false, "")
	fl.BoolVar(&o.version, "version", false, "")
	fl.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if o.version {
		fmt.Println("evtxparser", version)
		return 0
	}
	if o.input == "" && fl.NArg() == 1 {
		o.input = fl.Arg(0)
	}
	if o.input == "" {
		fmt.Fprint(os.Stderr, usage)
		fmt.Fprintln(os.Stderr, "\nerror: no input given; use -i <file or folder>")
		return 2
	}

	jobs, err := planJobs(o.input, o.output)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	asRoot := runningAsRoot()
	failed := 0
	for _, j := range jobs {
		n, errs, err := processFile(j, o, asRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", j.in, err)
			failed++
			continue
		}
		msg := fmt.Sprintf("parsed %d records from %s -> %s", n, j.in, j.out)
		if errs > 0 {
			msg += fmt.Sprintf(" (%d records could not be decoded, see their \"error\" field)", errs)
		}
		if asRoot {
			msg += " [world-readable]"
		}
		fmt.Fprintln(os.Stderr, msg)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

const usage = `evtxparser - parse Windows .evtx event logs into readable JSON

Usage:
  evtxparser -i <file.evtx | folder> [-o <output>] [options]

Options:
  -i, --input PATH    .evtx file, or a folder to search (recursively) for .evtx files
  -o, --output PATH   where to write the JSON
                        file input:   a file path (".json" is added if it has no
                                      extension) or an existing folder
                                      default: ./<name>.json
                        folder input: a folder, created if needed
                                      default: ./evtx_json/
  -q, --quiet         do not print the JSON to the terminal, only write the file
      --no-raw        leave out the "raw" XML of each event
      --version       print the version
  -h, --help          show this help

When run as root (for example with sudo), output files are made readable by
everyone (0644, folders 0755) and handed back to the user who ran sudo.

Examples:
  evtxparser -i Security.evtx
  evtxparser -i Security.evtx -o /tmp/security
  evtxparser -i C:\Windows\System32\winevt\Logs -o C:\evtx_json -q
  sudo evtxparser -i /mnt/evidence/Security.evtx -o /tmp/security
`

func planJobs(input, output string) ([]job, error) {
	st, err := os.Stat(input)
	if err != nil {
		return nil, err
	}

	if !st.IsDir() {
		out := output
		switch {
		case out == "":
			out = jsonName(input)
		case isDir(out) || strings.HasSuffix(out, "/") || strings.HasSuffix(out, string(os.PathSeparator)):
			out = filepath.Join(out, jsonName(input))
		case filepath.Ext(out) == "":
			out += ".json"
		}
		if samePath(input, out) {
			return nil, fmt.Errorf("output %s would overwrite the input file", out)
		}
		return []job{{in: input, out: out}}, nil
	}

	outDir := output
	if outDir == "" {
		outDir = "evtx_json"
	}
	if st, err := os.Stat(outDir); err == nil && !st.IsDir() {
		return nil, fmt.Errorf("input is a folder, so -o must be a folder, but %s is a file", outDir)
	}
	var jobs []job
	err = filepath.WalkDir(input, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".evtx") {
			return nil
		}
		rel, err := filepath.Rel(input, path)
		if err != nil {
			return err
		}
		jobs = append(jobs, job{in: path, out: filepath.Join(outDir, strings.TrimSuffix(rel, filepath.Ext(rel))+".json")})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("no .evtx files found in %s", input)
	}
	return jobs, nil
}

func jsonName(input string) string {
	base := filepath.Base(input)
	return strings.TrimSuffix(base, filepath.Ext(base)) + ".json"
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func samePath(a, b string) bool {
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(sa, sb)
}

type Entry struct {
	RecordNumber uint64           `json:"record_number"`
	Timestamp    string           `json:"timestamp"`
	EventID      any              `json:"event_id"`
	Level        string           `json:"level"`
	Hostname     string           `json:"hostname"`
	Provider     string           `json:"provider"`
	Channel      string           `json:"channel"`
	Task         any              `json:"task,omitempty"`
	Opcode       any              `json:"opcode,omitempty"`
	Keywords     string           `json:"keywords,omitempty"`
	ProcessID    any              `json:"process_id,omitempty"`
	ThreadID     any              `json:"thread_id,omitempty"`
	UserID       string           `json:"user_id,omitempty"`
	ActivityID   string           `json:"activity_id,omitempty"`
	Message      string           `json:"message,omitempty"`
	EventData    *evtx.OrderedMap `json:"event_data,omitempty"`
	Raw          string           `json:"raw,omitempty"`
	Error        string           `json:"error,omitempty"`
}

func processFile(j job, o options, asRoot bool) (records, recordErrors int, err error) {
	f, err := evtx.Open(j.in)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	total, err := f.CountRecords()
	if err != nil {
		return 0, 0, err
	}

	created, err := mkdirAllTracked(filepath.Dir(j.out))
	if err != nil {
		return 0, 0, err
	}
	if asRoot {
		for _, d := range created {
			makeReadable(d, 0o755)
		}
	}

	out, err := os.OpenFile(j.out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, 0, err
	}
	fileBuf := bufio.NewWriterSize(out, 1<<20)
	var w io.Writer = fileBuf
	var termBuf *bufio.Writer
	if !o.quiet {
		termBuf = bufio.NewWriterSize(os.Stdout, 1<<16)
		w = io.MultiWriter(fileBuf, termBuf)
	}

	absIn, _ := filepath.Abs(j.in)
	fmt.Fprintf(w, "{\n  \"file_path\": %s,\n  \"log_type\": \"evtx\",\n  \"parsed_at\": %q,\n  \"total_records\": %d,\n  \"entries\": [",
		jsonString(absIn), time.Now().UTC().Format(time.RFC3339), total)

	first := true
	warnings, werr := f.Walk(func(rec *evtx.Record) error {
		if first {
			io.WriteString(w, "\n    ")
			first = false
		} else {
			io.WriteString(w, ",\n    ")
		}
		e := buildEntry(rec, !o.noRaw)
		if e.Error != "" {
			recordErrors++
		}
		records++

		var sb strings.Builder
		enc := json.NewEncoder(&sb)
		enc.SetEscapeHTML(false)
		enc.SetIndent("    ", "  ")
		if err := enc.Encode(e); err != nil {
			return err
		}
		_, err := io.WriteString(w, strings.TrimSuffix(sb.String(), "\n"))
		return err
	})
	if !first {
		io.WriteString(w, "\n  ")
	}
	io.WriteString(w, "]")
	if f.Header.Flags&evtx.FlagDirty != 0 {
		warnings = append([]string{"log file was not closed cleanly (dirty flag set); all records found on disk were read"}, warnings...)
	}
	if len(warnings) > 0 {
		b, _ := json.MarshalIndent(warnings, "  ", "  ")
		fmt.Fprintf(w, ",\n  \"warnings\": %s", b)
	}
	io.WriteString(w, "\n}\n")

	if termBuf != nil {
		termBuf.Flush()
	}
	if err := fileBuf.Flush(); err != nil && werr == nil {
		werr = err
	}
	if err := out.Close(); err != nil && werr == nil {
		werr = err
	}
	if asRoot {
		makeReadable(j.out, 0o644)
	}
	return records, recordErrors, werr
}

func buildEntry(rec *evtx.Record, includeRaw bool) Entry {
	e := Entry{
		RecordNumber: rec.ID,
		Timestamp:    rec.Written.Format(evtx.TimeFormat),
	}
	if rec.Err != nil {
		e.Error = rec.Err.Error()
		e.Level = "UNKNOWN"
		return e
	}
	root := rec.Root
	sys := root.Child("System")

	if t, ok := sys.Child("TimeCreated").Attr("SystemTime"); ok && t != "" {
		e.Timestamp = t
	}
	e.EventID = number(sys.Child("EventID").Value())
	e.Level = levelName(sys.Child("Level").Value())
	e.Hostname = sys.Child("Computer").Text()
	e.Channel = sys.Child("Channel").Text()
	if p := sys.Child("Provider"); p != nil {
		e.Provider, _ = p.Attr("Name")
		if e.Provider == "" {
			e.Provider, _ = p.Attr("EventSourceName")
		}
	}
	if el := sys.Child("Task"); el != nil {
		e.Task = number(el.Value())
	}
	if el := sys.Child("Opcode"); el != nil {
		e.Opcode = number(el.Value())
	}
	e.Keywords = sys.Child("Keywords").Text()
	if ex := sys.Child("Execution"); ex != nil {
		if v, ok := ex.Attr("ProcessID"); ok {
			e.ProcessID = number(v)
		}
		if v, ok := ex.Attr("ThreadID"); ok {
			e.ThreadID = number(v)
		}
	}
	e.UserID, _ = sys.Child("Security").Attr("UserID")
	e.ActivityID, _ = sys.Child("Correlation").Attr("ActivityID")

	data := evtx.NewOrderedMap()
	for _, c := range root.Elements() {
		switch c.Name {
		case "System":
		case "EventData":
			merge(data, evtx.EventDataJSON(c))
		case "UserData":

			for _, payload := range c.Elements() {
				fields := payload.Elements()
				if len(fields) == 0 {
					data.Set(payload.Name, payload.ToJSON())
				}
				for _, fld := range fields {
					data.Set(fld.Name, fld.ToJSON())
				}
			}
		case "RenderingInfo":

			e.Message = strings.TrimSpace(c.Child("Message").Text())
		default:
			data.Set(c.Name, c.ToJSON())
		}
	}
	if data.Len() > 0 {
		e.EventData = data
	}
	if includeRaw {
		e.Raw = root.XML()
	}
	return e
}

func merge(dst, src *evtx.OrderedMap) {
	for _, k := range src.Keys() {
		v, _ := src.Get(k)
		dst.Set(k, v)
	}
}

func number(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
		return n
	}
	if s == "" {
		return nil
	}
	return s
}

func levelName(v any) string {
	var n uint64
	switch x := number(v).(type) {
	case uint64:
		n = x
	case int64:
		n = uint64(x)
	case nil:
		return "INFO"
	default:
		return fmt.Sprint(x)
	}
	switch n {
	case 0, 4:
		return "INFO"
	case 1:
		return "CRITICAL"
	case 2:
		return "ERROR"
	case 3:
		return "WARNING"
	case 5:
		return "VERBOSE"
	}
	return "LEVEL_" + strconv.FormatUint(n, 10)
}

func jsonString(s string) string {
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	return strings.TrimSuffix(sb.String(), "\n")
}

func runningAsRoot() bool {
	return runtime.GOOS != "windows" && os.Geteuid() == 0
}

func makeReadable(path string, mode os.FileMode) {
	if err := os.Chmod(path, mode); err != nil {
		fmt.Fprintf(os.Stderr, "warning: chmod %s: %v\n", path, err)
	}
	uid, errU := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, errG := strconv.Atoi(os.Getenv("SUDO_GID"))
	if errU == nil && errG == nil {
		if err := os.Chown(path, uid, gid); err != nil {
			fmt.Fprintf(os.Stderr, "warning: chown %s: %v\n", path, err)
		}
	}
}

func mkdirAllTracked(dir string) ([]string, error) {
	var missing []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		}
		missing = append(missing, d)
		if parent := filepath.Dir(d); parent == d {
			break
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	for i, k := 0, len(missing)-1; i < k; i, k = i+1, k-1 {
		missing[i], missing[k] = missing[k], missing[i]
	}
	return missing, nil
}
