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
//
// A session takes the transcript when it has read a whole message, but go-smtp
// reads the socket ahead of its parser, and a client may pipeline the next
// message behind the end of the current one. Read therefore never hands out
// bytes past the end of a message in one call, and holds them back until
// go-smtp asks for more, which it does only after the session took the
// transcript. The held bytes are recorded when they are handed out.
type transcriptConn struct {
	net.Conn
	mu     sync.Mutex
	line   []byte
	lines  []byte
	inData bool
	skip   int64
	// lastChunk is set while skip counts the last chunk of a BDAT message.
	lastChunk bool
	// held is read from the socket but not handed out yet, at most one Read
	// buffer. Only Read uses it, and go-smtp reads from one goroutine.
	held []byte
	// pending counts the lines read that go-smtp has not replied to yet, and
	// dataReply is the position of the DATA reply among them, 0 if none. A
	// pipelining client sends MAIL, RCPT and DATA before any reply.
	pending   int
	dataReply int
}

func (c *transcriptConn) Read(p []byte) (int, error) {
	if len(c.held) > 0 {
		used := c.record(p[:copy(p, c.held)])
		c.held = c.held[used:]

		return used, nil
	}

	n, err := c.Conn.Read(p)

	used := c.record(p[:n])
	if used < n {
		// The error, if any, shows again on the next socket read.
		c.held = append(c.held, p[used:n]...)
		err = nil
	}

	return used, err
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
	for _, line := range bytes.SplitAfter(p, []byte("\n")) {
		// Only the last line of a reply has a space or nothing after the code.
		if len(line) < 3 || (len(line) > 3 && line[3] == '-') || c.pending == 0 {
			continue
		}
		c.pending--
		if c.dataReply > 0 {
			c.dataReply--
			if c.dataReply == 0 {
				c.inData = bytes.HasPrefix(line, []byte("354"))
			}
		}
	}
}

// record adds data to the transcript, up to the end of a message, and returns
// how many bytes it used.
func (c *transcriptConn) record(data []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	total := len(data)

	for len(data) > 0 {
		if c.skip > 0 {
			n := min(c.skip, int64(len(data)))
			c.skip -= n
			data = data[n:]

			if c.skip == 0 && c.lastChunk {
				c.lastChunk = false

				return total - len(data)
			}

			continue
		}

		eol := bytes.IndexByte(data, '\n')
		if eol < 0 {
			c.appendLine(data)

			return total
		}

		c.appendLine(data[:eol+1])
		data = data[eol+1:]

		if c.endLine() {
			return total - len(data)
		}
	}

	return total
}

func (c *transcriptConn) appendLine(p []byte) {
	if room := smtpTranscriptLimit - len(c.line); room > 0 {
		c.line = append(c.line, p[:min(room, len(p))]...)
	}
}

// endLine records the line and reports whether it ends a message: the "." of
// DATA, or the BDAT command of the last chunk when that chunk is empty.
func (c *transcriptConn) endLine() bool {
	line := c.line
	c.line = c.line[:0]
	cmd := strings.TrimRight(string(line), "\r\n")

	if c.inData {
		if cmd != "." {
			return false
		}

		c.inData = false
		c.pending++
		c.keep(line)

		return true
	}

	c.keep(line)
	c.pending++

	verb, arg, _ := strings.Cut(cmd, " ")
	switch {
	case strings.EqualFold(verb, "DATA"):
		c.dataReply = c.pending
	case strings.EqualFold(verb, "BDAT"):
		// The chunk follows at once, without waiting for a reply.
		size, last := parseBdat(arg)
		if size == 0 {
			return last
		}

		c.skip = size
		c.lastChunk = last
	}

	return false
}

// parseBdat returns the size of the chunk that follows a BDAT command and
// whether it is the last one. It accepts what go-smtp accepts: no chunk follows a
// command that go-smtp refuses, and the next command must not be taken for one.
func parseBdat(arg string) (int64, bool) {
	args := strings.Fields(arg)
	if len(args) == 0 {
		return 0, false
	}

	options := args[1:]

	last := len(options) == 1 && strings.EqualFold(options[0], "LAST")
	if len(options) > 0 && !last {
		return 0, false
	}

	size, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return 0, false
	}

	return int64(size), last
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

// takeTranscript returns the commands kept so far and drops them, so the next
// message on the connection, often for another recipient, starts empty.
func (c *transcriptConn) takeTranscript() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := string(c.lines)
	c.lines = c.lines[:0]
	return t
}
