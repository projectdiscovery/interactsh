package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/projectdiscovery/gologger"
)

// interactshBackend is the emersion/go-smtp Backend for collaborator SMTP.
type interactshBackend struct {
	srv *SMTPServer
}

func (b *interactshBackend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	transcript, _ := c.Conn().(*transcriptConn)
	return &interactshSession{
		srv:        b.srv,
		remote:     c.Conn().RemoteAddr(),
		transcript: transcript,
	}, nil
}

// errAbandonedTransaction refuses mail on a connection that abandoned a
// transaction. The 4xx reply makes a sender retry on a new connection. The code
// is explicit because go-smtp turns any other error of Data into a 554.
var errAbandonedTransaction = &smtp.SMTPError{
	Code:         451, //nolint:mnd // the SMTP reply code
	EnhancedCode: smtp.EnhancedCode{4, 0, 0},
	Message:      "a transaction was abandoned on this connection, reconnect to send another message",
}

// interactshSession accepts all mail and auth, then forwards message bodies
// to the existing interaction storage path.
//
// go-smtp reads a BDAT message in a goroutine and does not wait for it when
// the transaction is reset. If the next BDAT transaction starts before that
// goroutine ends, the old result goes to the new transaction and one of the
// two goroutines blocks for ever, keeping its connection in memory
// (emersion/go-smtp#326). So once a transaction with recipients is reset
// before its message was read to the end, or a second MAIL arrives inside it,
// the session accepts no further mail. mu guards the fields below, which Data
// reads from that goroutine.
type interactshSession struct {
	srv        *SMTPServer
	remote     net.Addr
	transcript *transcriptConn

	mu        sync.Mutex
	from      string
	to        []string
	complete  bool
	abandoned bool
}

func (s *interactshSession) AuthMechanisms() []string {
	return []string{sasl.Plain, sasl.Login}
}

func (s *interactshSession) Auth(mech string) (sasl.Server, error) {
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			return nil
		}), nil
	case sasl.Login:
		return &acceptLoginServer{}, nil
	default:
		return nil, smtp.ErrAuthUnknownMechanism
	}
}

func (s *interactshSession) Mail(from string, _ *smtp.MailOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// go-smtp accepts MAIL inside an open transaction and keeps its recipients,
	// who must not receive the next message.
	if len(s.to) > 0 {
		s.abandoned = true
	}

	if s.abandoned {
		return errAbandonedTransaction
	}
	s.from = from
	return nil
}

func (s *interactshSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.abandoned {
		return errAbandonedTransaction
	}

	s.to = append(s.to, to)
	return nil
}

// Data keeps at most MaxBodySize bytes of the message, so a large message is
// still recorded, truncated. It then reads and drops the rest, and sets
// complete only when that read reaches the end: an aborted BDAT transaction
// fails it with smtp.ErrDataReset, after a message over MaxBodySize was
// already recorded.
func (s *interactshSession) Data(r io.Reader) error {
	s.mu.Lock()
	abandoned := s.abandoned
	s.mu.Unlock()

	if abandoned {
		return errAbandonedTransaction
	}

	body, err := io.ReadAll(io.LimitReader(r, s.srv.options.GetMaxBodySize()))
	if err != nil {
		return err
	}
	s.mu.Lock()
	from, to := s.from, s.to
	s.mu.Unlock()
	// Read the rest of an oversized message first: its closing "." is part of
	// this message's commands, not the next one's.
	_, drainErr := io.Copy(io.Discard, r)
	var transcript string
	if s.transcript != nil {
		transcript = s.transcript.takeTranscript()
	}
	if err := s.srv.deliverSMTP(s.remote, from, to, body, transcript); err != nil {
		return err
	}
	if drainErr != nil {
		return drainErr
	}
	s.mu.Lock()
	s.complete = true
	s.mu.Unlock()
	return nil
}

func (s *interactshSession) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.to) > 0 && !s.complete {
		s.abandoned = true
	}
	s.from = ""
	s.to = nil
	s.complete = false
}

func (s *interactshSession) Logout() error {
	return nil
}

// acceptLoginServer implements LOGIN auth and always succeeds, matching the
// previous interactsh behavior of accepting any credentials.
type acceptLoginServer struct {
	step int
}

func (a *acceptLoginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	a.step++
	switch a.step {
	case 1:
		return []byte("Password:"), false, nil
	case 2:
		return nil, true, nil
	default:
		return nil, true, nil
	}
}

func (h *SMTPServer) deliverSMTP(remoteAddr net.Addr, from string, to []string, body []byte, transcript string) error {
	atomic.AddUint64(&h.options.Stats.Smtp, 1)

	buf := bytes.NewBuffer(makeSMTPHeaders(remoteAddr, h.options.Domains[0], to))
	buf.Write(body)
	dataString := buf.String()

	gologger.Debug().Msgf("New SMTP request: %s %s %v %s\n", remoteAddr, from, to, dataString)
	h.storeSMTPRecipients(remoteAddr, from, dataString, transcript, to)
	return nil
}

// makeSMTPHeaders mirrors the Received header the previous smtpd integration
// attached before the message body.
func makeSMTPHeaders(remoteAddr net.Addr, hostname string, to []string) []byte {
	if len(to) == 0 {
		return nil
	}
	host, _, _ := net.SplitHostPort(remoteAddr.String())
	if host == "" {
		host = remoteAddr.String()
	}
	now := time.Now().Format("Mon, _2 Jan 2006 15:04:05 -0700 (MST)")
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "Received: from %s ([%s])\r\n", host, host)
	fmt.Fprintf(&buffer, "        by %s (interactsh) with SMTP\r\n", hostname)
	fmt.Fprintf(&buffer, "        for <%s>; %s\r\n", to[0], now)
	return buffer.Bytes()
}
