package server

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// smtpTranscriptLimit caps the commands kept for one connection.
const smtpTranscriptLimit = 64 << 10

// transcriptListener records what each client sends. go-smtp hands sessions
// parsed addresses only, and its Debug writer is shared by every connection,
// so the commands as the client wrote them are taken from the connection.
type transcriptListener struct{ net.Listener }

func (l transcriptListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// go-smtp sets a read deadline per command, but a TLS handshake through
	// the wrapper runs before the first one.
	_ = conn.SetReadDeadline(time.Now().Add(smtpTimeout))
	return &transcriptConn{Conn: conn}, nil
}

// transcriptConn keeps the command lines a client sends, without message
// bodies. go-smtp reads a BDAT message in another goroutine, so mu guards it.
type transcriptConn struct {
	net.Conn
	mu       sync.Mutex
	line     []byte
	lines    []byte
	dataSent bool
	inData   bool
	skip     int64
}

func (c *transcriptConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.record(p[:n])
	return n, err
}

func (c *transcriptConn) Write(p []byte) (int, error) {
	c.replied(p)
	return c.Conn.Write(p)
}

// replied starts a message body only when the server accepted DATA, so the
// commands after a refused DATA are still kept.
func (c *transcriptConn) replied(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dataSent {
		c.dataSent = false
		c.inData = bytes.HasPrefix(p, []byte("354"))
	}
}

func (c *transcriptConn) record(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p) > 0 {
		if c.skip > 0 {
			n := min(c.skip, int64(len(p)))
			c.skip -= n
			p = p[n:]
			continue
		}
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			c.appendLine(p)
			return
		}
		c.appendLine(p[:i+1])
		p = p[i+1:]
		c.endLine()
	}
}

func (c *transcriptConn) appendLine(p []byte) {
	if room := smtpTranscriptLimit - len(c.line); room > 0 {
		c.line = append(c.line, p[:min(room, len(p))]...)
	}
}

func (c *transcriptConn) endLine() {
	line := c.line
	c.line = c.line[:0]
	cmd := strings.TrimRight(string(line), "\r\n")
	if c.inData {
		if cmd == "." {
			c.inData = false
			c.keep(line)
		}
		return
	}
	c.keep(line)
	verb, arg, _ := strings.Cut(cmd, " ")
	switch {
	case strings.EqualFold(verb, "DATA"):
		c.dataSent = true
	case strings.EqualFold(verb, "BDAT"):
		// The chunk follows at once, without waiting for a reply.
		size, _, _ := strings.Cut(arg, " ")
		if n, err := strconv.ParseInt(size, 10, 64); err == nil && n > 0 {
			c.skip = n
		}
	}
}

func (c *transcriptConn) keep(line []byte) {
	if len(c.lines)+len(line) <= smtpTranscriptLimit {
		c.lines = append(c.lines, line...)
	}
}

func (c *transcriptConn) transcript() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.lines)
}
