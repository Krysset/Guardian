// Package mail sends Guardian's emails: confirmation links, password reset links and security notices.
//
// Emails are queued and sent in the background, so a page answers at once and its timing does not reveal
// whether an email went out (the password-reset page must not tell whether an account exists). The queue
// lives in memory: an email queued just before a replica stops is lost, and the user asks for a new link.
// That is acceptable for links and notices; nothing else depends on an email arriving.
package mail

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"guardian/internal/theme"
	"guardian/internal/trace"
)

// Message is one email to one recipient.
type Message struct {
	To      string
	Subject string
	Text    string // the plain-text part
	HTML    string // the HTML part
}

// Sender delivers a message, or fails.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Emails by status, per replica: guardian_mail_total counts each email once when it is queued and once
// more when it ends (sent, failed or dropped); guardian_mail_in_queue is how many are queued and not ended
// yet, those waiting for a retry included.
var (
	emails = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "guardian", Name: "mail_total",
		Help: "Emails by status: queued (accepted for sending), sent, failed (given up after retries) or dropped (not queued: the queue was full).",
	}, []string{"status"})
	inQueue atomic.Int64
	_       = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "guardian", Name: "mail_in_queue",
		Help: "Emails queued on this replica and not yet sent or given up, including those waiting for a retry. New ones are dropped while 256 wait for a worker.",
	}, func() float64 { return float64(inQueue.Load()) })
)

func init() {
	for _, s := range []string{"queued", "sent", "failed", "dropped"} {
		emails.WithLabelValues(s)
	}
}

const queueSize = 256

// retryDelays are the waits between attempts. A failed email is given up after the last one.
var retryDelays = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

// workers send the queue in parallel, so one slow or failing message cannot hold back a password reset.
// A message that fails waits for its retry on a timer, not in a worker.
const workers = 4

var (
	mu     sync.RWMutex
	sender Sender
	queue  chan queued
	site   = Site{Name: theme.DefaultTitle, Colors: theme.DefaultEmail}
)

// Site is what the emails say about who sends them, and how they look.
type Site struct {
	Name   string            // THEME_TITLE: the sender's name, the email header and the footer, e.g. "Hyrule"
	Host   string            // the issuer's host, e.g. auth.example.com
	Colors theme.EmailColors // from THEME_COLORS; the built-in colours when empty
}

// Configure sets the sender and starts the background queue. A nil sender turns email off: Enabled reports
// false and Enqueue drops messages. What the emails look like is SetSite's.
func Configure(s Sender) {
	mu.Lock()
	defer mu.Unlock()
	sender = s
	if s != nil && queue == nil {
		queue = make(chan queued, queueSize)
		for i := 0; i < workers; i++ {
			go work(queue)
		}
	}
}

// Enabled reports whether Guardian can send email. Without it, sign-up has no email field and passwords
// can only be reset by an administrator.
func Enabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return sender != nil
}

// SiteName is what this Guardian is called in emails and authenticator apps.
func SiteName() string { return currentSite().Name }

// SetSite sets the name, host and colours of the emails (and the name authenticator apps show), whether or
// not email is on.
func SetSite(info Site) {
	mu.Lock()
	defer mu.Unlock()
	setSite(info)
}

func setSite(info Site) {
	site = info
	if site.Name == "" {
		site.Name = theme.DefaultTitle
	}
	if site.Colors == (theme.EmailColors{}) {
		site.Colors = theme.DefaultEmail
	}
}

func currentSite() Site {
	mu.RLock()
	defer mu.RUnlock()
	return site
}

// Enqueue queues a message for sending and returns at once. The context's trace id (that of the request
// that caused the email) goes with it, so a failure is logged under it.
func Enqueue(ctx context.Context, m Message) {
	mu.RLock()
	q, on := queue, sender != nil
	mu.RUnlock()
	if !on {
		return
	}
	inFlight.Add(1)
	select {
	case q <- queued{Message: m, trace: trace.ID(ctx)}:
		emails.WithLabelValues("queued").Inc()
		inQueue.Add(1)
	default:
		inFlight.Done()
		emails.WithLabelValues("dropped").Inc()
		slog.ErrorContext(ctx, "email queue is full; an email was dropped")
	}
}

// inFlight counts the queued messages not yet sent or given up, for Wait.
var inFlight sync.WaitGroup

// queued is a message, the trace id of the request that caused it, and how many times it was tried.
type queued struct {
	Message
	trace   string
	attempt int
}

func work(q chan queued) {
	for m := range q {
		deliver(m)
	}
}

// Wait blocks until every queued message is sent or given up, or ctx ends. Commands that run once (and
// then exit) call it, so their emails are not lost with the process.
func Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() { inFlight.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// deliver sends one message once. A failure is tried again after its delay, on a timer, so the worker goes
// on with the queue meanwhile. Nothing about the recipient reaches the log: not the address (also when the
// mail server's answer repeats it), and not the subject, which can name people and groups.
func deliver(m queued) {
	mu.RLock()
	s := sender
	mu.RUnlock()
	logCtx := trace.With(context.Background(), m.trace)
	ctx, cancel := context.WithTimeout(logCtx, 30*time.Second)
	err := s.Send(ctx, m.Message)
	cancel()
	switch {
	case err == nil:
		emails.WithLabelValues("sent").Inc()
		inQueue.Add(-1)
		inFlight.Done()
	case m.attempt == len(retryDelays):
		emails.WithLabelValues("failed").Inc()
		inQueue.Add(-1)
		slog.ErrorContext(logCtx, "an email could not be sent", "error", redact(err, m.To))
		inFlight.Done()
	default:
		slog.WarnContext(logCtx, "sending an email failed; trying again", "error", redact(err, m.To), "attempt", m.attempt+1)
		m.attempt++
		time.AfterFunc(retryDelays[m.attempt-1], func() { deliver(m) })
	}
}

// addressRe finds anything shaped like an email address in a mail server's answer.
var addressRe = regexp.MustCompile(`[^\s<>"'(),;:]+@[^\s<>"'(),;:]+`)

// redact is an error's text without the recipient's address or anything else that looks like one. Mail
// servers often quote the address when they refuse it ("550 5.1.1 <someone@example.com>: unknown user").
func redact(err error, to string) string {
	text := err.Error()
	if to != "" {
		text = strings.ReplaceAll(text, to, "(address)")
	}
	return addressRe.ReplaceAllString(text, "(address)")
}

// Capture is a Sender for tests: it keeps every message.
type Capture struct {
	mu   sync.Mutex
	msgs []Message
}

func (c *Capture) Send(_ context.Context, m Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
	return nil
}

// Messages returns the messages sent so far.
func (c *Capture) Messages() []Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Message(nil), c.msgs...)
}

// Reset forgets the messages sent so far.
func (c *Capture) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = nil
}

// WaitFor waits up to two seconds for a message to the address whose subject contains subject, and
// returns the newest such message.
func (c *Capture) WaitFor(to, subject string) (Message, bool) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		msgs := c.Messages()
		for i := len(msgs) - 1; i >= 0; i-- {
			if msgs[i].To == to && strings.Contains(msgs[i].Subject, subject) {
				return msgs[i], true
			}
		}
		if time.Now().After(deadline) {
			return Message{}, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// WaitCount waits up to two seconds until at least n messages were sent, and returns them all. Sending is
// asynchronous (the queue's workers), so tests that count emails wait for them.
func (c *Capture) WaitCount(n int) []Message {
	deadline := time.Now().Add(2 * time.Second)
	for {
		if msgs := c.Messages(); len(msgs) >= n || time.Now().After(deadline) {
			return msgs
		}
		time.Sleep(10 * time.Millisecond)
	}
}
