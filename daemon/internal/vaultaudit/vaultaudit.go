// Package vaultaudit implements the offline half of F9.5: it reads a Vault (or
// OpenBao) file-audit-device log and checks that every external-backend
// credential read recorded in an opslify session trace has a matching,
// successful entry in Vault's own audit log.
//
// It is pure logic over two parsed inputs. It never contacts Vault: the
// operator exports the audit file and runs `opslify verify <s> --vault-audit`.
package vaultaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/opslify-com/opslifyd/internal/trace"
)

// sessionHeaderKey is how Vault records the X-Opslify-Session request header
// (lower-cased) once it is configured for auditing.
const sessionHeaderKey = "x-opslify-session"

// Entry is the part of one audit-log response record the check needs.
type Entry struct {
	RequestID string
	Path      string // the request path, relative to its namespace
	Operation string
	Error     string
	Session   string // the X-Opslify-Session header, when Vault audits it
}

// Log is the response records of an audit log, indexed by request id.
type Log struct {
	byID    map[string]Entry
	Records int // response records read
	Skipped int // lines that were not JSON audit records
}

// rawRecord mirrors the fields of a Vault file-audit JSON line that are read.
type rawRecord struct {
	Type    string `json:"type"`
	Error   string `json:"error"`
	Request *struct {
		ID        string              `json:"id"`
		Path      string              `json:"path"`
		Operation string              `json:"operation"`
		Headers   map[string][]string `json:"headers"`
		Namespace *struct {
			Path string `json:"path"`
		} `json:"namespace"`
	} `json:"request"`
}

// Parse reads a file-audit log (one JSON object per line). Only "response"
// records are kept: a request record proves an attempt, a response record
// proves the outcome. When want is non-nil, only those request ids are kept,
// so a large log costs memory in proportion to the session, not the log.
func Parse(r io.Reader, want map[string]bool) (*Log, error) {
	l := &Log{byID: map[string]Entry{}}
	dec := json.NewDecoder(r)
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			return l, nil
		}
		if err != nil {
			return nil, fmt.Errorf("vault audit log: record %d: %w", l.Records+l.Skipped+1, err)
		}
		var rec rawRecord
		if json.Unmarshal(raw, &rec) != nil || rec.Request == nil {
			l.Skipped++
			continue
		}
		if rec.Type != "response" {
			continue
		}
		l.Records++
		id := rec.Request.ID
		if id == "" || (want != nil && !want[id]) {
			continue
		}
		path := rec.Request.Path
		if ns := rec.Request.Namespace; ns != nil && ns.Path != "" {
			path = strings.TrimPrefix(path, ns.Path)
		}
		e := Entry{RequestID: id, Path: path, Operation: rec.Request.Operation, Error: rec.Error}
		if h := rec.Request.Headers[sessionHeaderKey]; len(h) > 0 {
			e.Session = h[0]
		}
		l.byID[id] = e
	}
}

// Lookup returns the response record for a request id.
func (l *Log) Lookup(id string) (Entry, bool) {
	e, ok := l.byID[id]
	return e, ok
}

// Problem kinds.
const (
	Missing         = "missing"          // no response record with this request id
	PathMismatch    = "path_mismatch"    // the record read a different path
	Failed          = "failed"           // Vault recorded an error for the request
	SessionMismatch = "session_mismatch" // the record is labelled with another session
	NoRequestID     = "no_request_id"    // the trace recorded no request id to look up
)

// Read is one external credential read taken from a trace.
type Read struct {
	Seq       uint64
	Ref       string
	Backend   string
	Path      string
	RequestID string
	LeaseID   string
}

// Result is the check of one read.
type Result struct {
	Read
	OK      bool
	Problem string // one of the problem kinds; empty when OK
	Detail  string
}

// Report is the whole correlation.
type Report struct {
	SessionID string
	Results   []Result
}

// Matched counts the reads with a matching audit record.
func (r Report) Matched() int {
	n := 0
	for _, x := range r.Results {
		if x.OK {
			n++
		}
	}
	return n
}

// OK reports whether every read matched.
func (r Report) OK() bool { return r.Matched() == len(r.Results) }

// Reads returns the successful external-backend credential reads in a trace:
// cred.resolve events with success=true that name an external backend or carry
// a backend request id. Local-vault reads and traces from before F9 yield none.
func Reads(events []trace.Event) []Read {
	var out []Read
	for _, ev := range events {
		if ev.Type != trace.TypeCredResolve {
			continue
		}
		p := ev.Payload
		if ok, _ := p["success"].(bool); !ok {
			continue
		}
		rd := Read{Seq: ev.Seq, Ref: str(p, "ref"), Backend: str(p, "backend"), Path: str(p, "path"),
			RequestID: str(p, "backend_request_id"), LeaseID: str(p, "lease_id")}
		if rd.Backend == "" && rd.RequestID == "" {
			continue // a local-vault read: nothing on the Vault side to match
		}
		if rd.Path == "" {
			rd.Path = pathOfRef(rd.Ref)
		}
		out = append(out, rd)
	}
	return out
}

// Want returns the request ids a set of reads needs, for Parse.
func Want(reads []Read) map[string]bool {
	w := map[string]bool{}
	for _, r := range reads {
		if r.RequestID != "" {
			w[r.RequestID] = true
		}
	}
	return w
}

// Correlate checks each read against the audit log.
func Correlate(sessionID string, reads []Read, l *Log) Report {
	rep := Report{SessionID: sessionID}
	for _, rd := range reads {
		res := Result{Read: rd}
		e, found := l.Lookup(rd.RequestID)
		switch {
		case rd.RequestID == "":
			res.Problem, res.Detail = NoRequestID, "the trace recorded no backend request id for this read"
		case !found:
			res.Problem, res.Detail = Missing, "no response record with request id "+rd.RequestID
		case e.Error != "":
			res.Problem, res.Detail = Failed, "Vault recorded an error: "+e.Error
		case rd.Path != "" && e.Path != rd.Path:
			res.Problem, res.Detail = PathMismatch, fmt.Sprintf("the trace read %q, the audit record is for %q", rd.Path, e.Path)
		case e.Session != "" && sessionID != "" && e.Session != sessionID:
			res.Problem, res.Detail = SessionMismatch, fmt.Sprintf("the audit record is labelled session %q", e.Session)
		default:
			res.OK = true
		}
		rep.Results = append(rep.Results, res)
	}
	sort.SliceStable(rep.Results, func(i, j int) bool { return rep.Results[i].Seq < rep.Results[j].Seq })
	return rep
}

func str(p map[string]any, k string) string {
	s, _ := p[k].(string)
	return s
}

// pathOfRef derives the backend-side path from a "<backend>:<path>[#field]" ref.
func pathOfRef(ref string) string {
	_, rest, ok := strings.Cut(ref, ":")
	if !ok {
		return ""
	}
	path, _, _ := strings.Cut(rest, "#")
	return path
}
