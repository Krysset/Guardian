// Package fault is Guardian's list of failures. Every error that a person, an app or a developer can meet
// has a Reason in catalogue.go: a stable code (what clients branch on), an HTTP status, and the words people
// read. The sign-in pages, the API (and through it the management UI) and the error pages all take their
// words from there, so one situation reads the same wherever it happens.
//
// A Problem is one occurrence: a Reason plus, for developers, the Detail of what exactly was wrong, and the
// Cause, which is logged with server errors and never sent. httpx.Fail answers an API request with one and
// web.Fail a page; both add the request's trace id.
package fault

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
)

// Reason is one kind of failure.
type Reason struct {
	Code    string // stable: snake_case, never changed once released
	Status  int    // the HTTP status
	Message string // for people: what happened and what to do, in plain words
}

// Problem is one failure: its reason, the detail for developers, and the cause (logged, never sent).
type Problem struct {
	Reason
	Detail string
	Cause  error
}

// With is the reason with a detail for developers: what exactly was wrong ("redirect_uri is not
// registered for this app").
func (r Reason) With(detail string) *Problem { return &Problem{Reason: r, Detail: detail} }

// From is the reason caused by an error, which is logged and never sent.
func (r Reason) From(err error) *Problem { return &Problem{Reason: r, Cause: err} }

// Failure is what the answering functions take: a Reason alone, or a Problem.
type Failure interface{ Problem() *Problem }

// Problem is the reason alone.
func (r Reason) Problem() *Problem { return &Problem{Reason: r} }

// Problem is the problem itself.
func (p *Problem) Problem() *Problem { return p }

// With sets the detail for developers.
func (p *Problem) With(detail string) *Problem { p.Detail = detail; return p }

func (p *Problem) Error() string {
	s := p.Code
	if p.Detail != "" {
		s += ": " + p.Detail
	}
	if p.Cause != nil {
		s += ": " + p.Cause.Error()
	}
	return s
}

func (p *Problem) Unwrap() error { return p.Cause }

// Is matches problems of the same reason: errors.Is(err, fault.LastAdmin.Problem()).
func (p *Problem) Is(target error) bool {
	t, ok := target.(*Problem)
	return ok && t.Code == p.Code
}

// As is the error's Problem, if it is or wraps one.
func As(err error) (*Problem, bool) {
	var p *Problem
	ok := errors.As(err, &p)
	return p, ok
}

// Stack is the calling goroutine's stack, skip frames up from the caller, as "function file:line" lines,
// without the runtime's and the router's frames and stopping at the HTTP server's own. It goes into the log line of a server error.
func Stack(skip int) []string {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(skip+2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	for {
		f, more := frames.Next()
		if strings.HasPrefix(f.Function, "net/http.") {
			break
		}
		// The panic machinery and the router's frames say nothing about what failed.
		if strings.HasPrefix(f.Function, "runtime.") || strings.HasPrefix(f.Function, "github.com/go-chi/") {
			if !more {
				break
			}
			continue
		}
		file := f.File
		if i := strings.Index(file, "/internal/"); i >= 0 {
			file = file[i+1:]
		} else if i := strings.LastIndex(file, "/"); i >= 0 {
			file = file[i+1:]
		}
		out = append(out, f.Function+" "+file+":"+strconv.Itoa(f.Line))
		if !more {
			break
		}
	}
	return out
}
