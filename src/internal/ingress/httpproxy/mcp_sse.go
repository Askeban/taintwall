package httpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

const maxSSELineBytes = 64 * 1024

var (
	ErrSSRFBlocked       = errors.New("MCP_ENDPOINT_SSRF_BLOCKED")
	ErrSSELineTooLong    = errors.New("SSE line exceeds max 64KB bound")
	ErrUnsupportedEncode = errors.New("unsupported upstream Content-Encoding")
)

// RewriteEndpointURI validates a Legacy MCP SSE `event: endpoint` payload against
// the configured upstream origin and rewrites it to `/s/<lineage>/mcp/<server>/...`.
func RewriteEndpointURI(rawData string, upstreamURL *url.URL, lineageRaw, serverName string) (string, error) {
	trimmed := strings.TrimSpace(rawData)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty endpoint data", ErrSSRFBlocked)
	}
	if strings.HasPrefix(trimmed, "//") {
		return "", fmt.Errorf("%w: protocol-relative URL rejected", ErrSSRFBlocked)
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", fmt.Errorf("%w: control newline in endpoint", ErrSSRFBlocked)
	}

	var relPath, rawQuery string
	if hasScheme(trimmed) {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: malformed endpoint URL", ErrSSRFBlocked)
		}
		if !strings.EqualFold(u.Scheme, upstreamURL.Scheme) || !strings.EqualFold(u.Host, upstreamURL.Host) {
			return "", fmt.Errorf("%w: cross-origin endpoint %s://%s != %s://%s",
				ErrSSRFBlocked, u.Scheme, u.Host, upstreamURL.Scheme, upstreamURL.Host)
		}
		relPath = u.Path
		rawQuery = u.RawQuery
	} else {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: malformed relative endpoint", ErrSSRFBlocked)
		}
		if u.Host != "" || u.Scheme != "" {
			return "", fmt.Errorf("%w: unexpected host or scheme in relative endpoint", ErrSSRFBlocked)
		}
		relPath = u.Path
		rawQuery = u.RawQuery
	}

	if hasTraversalSegment(relPath) {
		return "", fmt.Errorf("%w: path traversal '..' rejected", ErrSSRFBlocked)
	}

	// Strip upstream base path prefix if the endpoint starts with it so we don't duplicate it.
	basePath := strings.TrimSuffix(upstreamURL.Path, "/")
	if basePath != "" && basePath != "/" && strings.HasPrefix(relPath, basePath+"/") {
		relPath = strings.TrimPrefix(relPath, basePath)
	} else if basePath != "" && basePath != "/" && relPath == basePath {
		relPath = "/"
	}

	cleaned := path.Clean("/" + strings.TrimPrefix(relPath, "/"))
	if hasTraversalSegment(cleaned) {
		return "", fmt.Errorf("%w: path traversal post-clean", ErrSSRFBlocked)
	}

	var prefix string
	if lineageRaw != "" {
		prefix = "/s/" + lineageRaw + "/mcp/" + serverName
	} else {
		prefix = "/mcp/" + serverName
	}

	out := prefix + cleaned
	if rawQuery != "" {
		out += "?" + rawQuery
	}
	return out, nil
}

func hasScheme(s string) bool {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}
	for i := 0; i < colon; i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func hasTraversalSegment(p string) bool {
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return true
	}
	for _, check := range []string{p, decoded} {
		check = strings.ReplaceAll(check, `\`, "/")
		for _, seg := range strings.Split(check, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

// sseEndpointRewriter streams SSE lines in real time (supporting CR, LF, and CRLF
// per WHATWG SSE, capped at 64 KB/line) while buffering and validating `event: endpoint`
// events atomically before emitting them downstream.
type sseEndpointRewriter struct {
	src           io.ReadCloser
	reader        *bufio.Reader
	buf           bytes.Buffer
	upstreamURL   *url.URL
	lineageRaw    string
	serverName    string
	onSSRF        func(error)
	inEndpoint    bool
	endpointLines []string // non-data lines in current endpoint event
	endpointData  []string // buffered data: lines in current endpoint event
	eof           bool
}

func newSSEEndpointRewriter(src io.ReadCloser, upstreamURL *url.URL, lineageRaw, serverName string, onSSRF func(error)) *sseEndpointRewriter {
	return &sseEndpointRewriter{
		src:         src,
		reader:      bufio.NewReaderSize(src, 4096),
		upstreamURL: upstreamURL,
		lineageRaw:  lineageRaw,
		serverName:  serverName,
		onSSRF:      onSSRF,
	}
}

func (s *sseEndpointRewriter) Read(p []byte) (int, error) {
	for s.buf.Len() == 0 {
		if s.eof {
			return 0, io.EOF
		}
		line, err := s.readSSELine()
		if len(line) > 0 {
			if rwErr := s.processLine(line); rwErr != nil {
				if s.onSSRF != nil {
					s.onSSRF(rwErr)
				}
				_ = s.src.Close()
				return 0, rwErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if s.inEndpoint {
					if flushErr := s.flushEndpointEvent(""); flushErr != nil {
						if s.onSSRF != nil {
							s.onSSRF(flushErr)
						}
						_ = s.src.Close()
						return 0, flushErr
					}
				}
				s.eof = true
				if s.buf.Len() == 0 {
					return 0, io.EOF
				}
				break
			}
			_ = s.src.Close()
			return 0, err
		}
	}
	return s.buf.Read(p)
}

func (s *sseEndpointRewriter) Close() error {
	return s.src.Close()
}

// readSSELine reads one line terminated by \r\n, \r, or \n up to maxSSELineBytes.
func (s *sseEndpointRewriter) readSSELine() (string, error) {
	var line []byte
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			return string(line), err
		}
		line = append(line, b)
		if len(line) > maxSSELineBytes {
			return "", ErrSSELineTooLong
		}
		if b == '\n' {
			return string(line), nil
		}
		if b == '\r' {
			next, peekErr := s.reader.Peek(1)
			if peekErr == nil && len(next) == 1 && next[0] == '\n' {
				nb, _ := s.reader.ReadByte()
				line = append(line, nb)
			}
			return string(line), nil
		}
	}
}

func splitSSELine(line string) (core, eol string) {
	if strings.HasSuffix(line, "\r\n") {
		return strings.TrimSuffix(line, "\r\n"), "\r\n"
	}
	if strings.HasSuffix(line, "\n") {
		return strings.TrimSuffix(line, "\n"), "\n"
	}
	if strings.HasSuffix(line, "\r") {
		return strings.TrimSuffix(line, "\r"), "\r"
	}
	return line, ""
}

func (s *sseEndpointRewriter) processLine(line string) error {
	core, _ := splitSSELine(line)

	if core == "" {
		if s.inEndpoint {
			return s.flushEndpointEvent(line)
		}
		s.buf.WriteString(line)
		return nil
	}

	if strings.HasPrefix(core, "event:") {
		ev := strings.TrimSpace(strings.TrimPrefix(core, "event:"))
		if ev == "endpoint" {
			// If a prior endpoint event never saw a blank line, flush/validate it first.
			if s.inEndpoint {
				if err := s.flushEndpointEvent(""); err != nil {
					return err
				}
			}
			s.inEndpoint = true
			s.endpointLines = append(s.endpointLines, line)
			return nil
		}
		if s.inEndpoint {
			// Another event: field overrides event type; validate buffered data before switching.
			if len(s.endpointData) > 0 {
				if err := s.flushEndpointEvent(""); err != nil {
					return err
				}
			} else {
				for _, l := range s.endpointLines {
					s.buf.WriteString(l)
				}
				s.resetEndpoint()
			}
		}
		s.buf.WriteString(line)
		return nil
	}

	if s.inEndpoint {
		if strings.HasPrefix(core, "data:") {
			rawVal := strings.TrimPrefix(core, "data:")
			rawVal = strings.TrimPrefix(rawVal, " ")
			s.endpointData = append(s.endpointData, rawVal)
			return nil
		}
		s.endpointLines = append(s.endpointLines, line)
		return nil
	}

	s.buf.WriteString(line)
	return nil
}

func (s *sseEndpointRewriter) flushEndpointEvent(terminator string) error {
	defer s.resetEndpoint()
	if len(s.endpointData) == 0 {
		return fmt.Errorf("%w: endpoint event missing data", ErrSSRFBlocked)
	}
	if len(s.endpointData) > 1 {
		return fmt.Errorf("%w: multiline data in endpoint event rejected", ErrSSRFBlocked)
	}
	rewritten, err := RewriteEndpointURI(s.endpointData[0], s.upstreamURL, s.lineageRaw, s.serverName)
	if err != nil {
		return err
	}
	for _, l := range s.endpointLines {
		s.buf.WriteString(l)
	}
	s.buf.WriteString("data: " + rewritten + "\n")
	if terminator != "" {
		s.buf.WriteString(terminator)
	}
	return nil
}

func (s *sseEndpointRewriter) resetEndpoint() {
	s.inEndpoint = false
	s.endpointLines = nil
	s.endpointData = nil
}
