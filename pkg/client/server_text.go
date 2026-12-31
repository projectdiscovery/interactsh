package client

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// serverTextError returns an error that quotes a response body or message from
// the server after prefix. The text is escaped here, where it enters the error,
// so that every caller of the package gets it that way, not only the CLI. A
// prefix that holds text from the server must be escaped by the caller.
func serverTextError(prefix, text string) error {
	return fmt.Errorf("%s: %s", prefix, escapeControl(text)) //nolint:err113 // the server's text is the message
}

// escapeControl returns text, without surrounding whitespace, as text that is safe
// to print: control characters, Unicode format characters (such as bidi
// overrides and zero-width characters), line and paragraph separators, and
// bytes that are not valid UTF-8 are written as escapes like \x1b and \u202e.
// The server controls the text in its error responses, and left as it is, it
// could rewrite the terminal title, erase output, or forge lines of its own.
func escapeControl(text string) string {
	text = strings.TrimSpace(text)

	var out strings.Builder

	for pos := 0; pos < len(text); {
		char, size := utf8.DecodeRuneInString(text[pos:])

		switch {
		case char == utf8.RuneError && size == 1:
			fmt.Fprintf(&out, `\x%02x`, text[pos])
		case unicode.IsControl(char) || unicode.In(char, unicode.Cf, unicode.Zl, unicode.Zp):
			quoted := strconv.QuoteToASCII(string(char))
			out.WriteString(quoted[1 : len(quoted)-1])
		default:
			out.WriteString(text[pos : pos+size])
		}

		pos += size
	}

	return out.String()
}
