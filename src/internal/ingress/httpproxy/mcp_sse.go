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

const (
	maxSSELineBytes    = 64 * 1024
	maxSSEPayloadBytes = 10 * 1024 * 1024
)

var (
	ErrSSRFBlocked       = errors.New("MCP_ENDPOINT_SSRF_BLOCKED")
	ErrSSELineTooLong    = errors.New("SSE line exceeds max bound")
	ErrUnsupportedEncode = errors.New("unsupported upstream Content-Encoding")
)

// SSEPayloadInspector inspects or rewrites one complete SSE event's `data:` payload.
// Returning an error closes the SSE stream fail-closed.
type SSEPayloadInspector func(data []byte) ([]byte, error)

// RewriteEndpointURI validates a Legacy MCP SSE `event: endpoint` payload against
// the configured upstream origin and rewrites it to `/s/<lineage>/mcp/<server>/...`.
func RewriteEndpointURI(rawData string, upstreamURL *url.URL, lineageRaw, serverName string) (string, error) {
	return RewriteEndpointURIWithAgent(rawData, upstreamURL, "", lineageRaw, serverName)
}

// RewriteEndpointURIWithAgent preserves an optional /a/<agent_id> prefix when rewriting SSE endpoint URIs (RFC-007).
func RewriteEndpointURIWithAgent(rawData string, upstreamURL *url.URL, urlAgentID, lineageRaw, serverName string) (string, error) {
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

	var agentPrefix string
	if urlAgentID != "" {
		agentPrefix = "/a/" + urlAgentID
	}
	var prefix string
	if lineageRaw != "" {
		prefix = agentPrefix + "/s/" + lineageRaw + "/mcp/" + serverName
	} else {
		prefix = agentPrefix + "/mcp/" + serverName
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

// sseEndpointRewriter streams SSE events in real time (supporting CR, LF, and CRLF
// per WHATWG SSE). Every SSE event is buffered uniformly until blank-line/EOF
// dispatch so out-of-order fields (`data:` before `event: endpoint`) cannot bypass
// F09 SSRF validation, while total buffered bytes per event are strictly bounded.
type sseEndpointRewriter struct {
	src         io.ReadCloser
	reader      *bufio.Reader
	buf         bytes.Buffer
	upstreamURL *url.URL
	urlAgentID  string
	lineageRaw  string
	serverName  string
	onSSRF      func(error)
	onPayload   SSEPayloadInspector
	maxPayload  int64

	eventType  string   // last `event:` field in current event ("" = default "message")
	metaLines  []string // non-data lines in current event
	dataLines  []string // data: payloads in current event
	eventBytes int64    // total bytes buffered in current event (metaLines + dataLines)
	eof        bool
}

func withSSEURLAgentID(agentID string) func(*sseEndpointRewriter) {
	return func(rw *sseEndpointRewriter) {
		rw.urlAgentID = agentID
	}
}

func newSSEEndpointRewriter(src io.ReadCloser, upstreamURL *url.URL, lineageRaw, serverName string, onSSRF func(error), opts ...func(*sseEndpointRewriter)) *sseEndpointRewriter {
	rw := &sseEndpointRewriter{
		src:         src,
		reader:      bufio.NewReaderSize(src, 4096),
		upstreamURL: upstreamURL,
		lineageRaw:  lineageRaw,
		serverName:  serverName,
		onSSRF:      onSSRF,
		maxPayload:  maxSSEPayloadBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(rw)
		}
	}
	return rw
}

func withSSEPayloadInspector(fn SSEPayloadInspector, maxBytes int64) func(*sseEndpointRewriter) {
	return func(rw *sseEndpointRewriter) {
		rw.onPayload = fn
		if maxBytes > 0 {
			rw.maxPayload = maxBytes
		}
	}
}

func withSSEPreamble(preamble []byte) func(*sseEndpointRewriter) {
	return func(rw *sseEndpointRewriter) {
		if len(preamble) > 0 {
			rw.buf.Write(preamble)
		}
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
				if errors.Is(rwErr, ErrSSRFBlocked) && s.onSSRF != nil {
					s.onSSRF(rwErr)
				}
				_ = s.src.Close()
				return 0, rwErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if s.hasBufferedEvent() {
					if flushErr := s.flushEvent(""); flushErr != nil {
						if errors.Is(flushErr, ErrSSRFBlocked) && s.onSSRF != nil {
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

func (s *sseEndpointRewriter) hasBufferedEvent() bool {
	return s.eventType != "" || len(s.metaLines) > 0 || len(s.dataLines) > 0
}

// readSSELine reads one line terminated by \r\n, \r, or \n bounded by maxPayload
// (or strictly maxSSELineBytes when already inside an endpoint event).
func (s *sseEndpointRewriter) readSSELine() (string, error) {
	limit := int64(maxSSELineBytes)
	if s.eventType != "endpoint" && s.onPayload != nil && s.maxPayload > limit {
		limit = s.maxPayload
	}
	var line []byte
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			return string(line), err
		}
		line = append(line, b)
		if int64(len(line)) > limit {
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

	// Blank line terminates the current SSE event and dispatches it atomically.
	if core == "" {
		if s.hasBufferedEvent() {
			return s.flushEvent(line)
		}
		s.buf.WriteString(line)
		return nil
	}

	// Standalone keepalive comments outside an active event stream through immediately.
	if !s.hasBufferedEvent() && strings.HasPrefix(core, ":") {
		s.buf.WriteString(line)
		return nil
	}

	s.eventBytes += int64(len(line))
	if s.eventBytes > s.maxPayload {
		return ErrSSELineTooLong
	}

	if strings.HasPrefix(core, "event:") {
		s.eventType = strings.TrimSpace(strings.TrimPrefix(core, "event:"))
		if s.eventType == "endpoint" && s.eventBytes > maxSSELineBytes {
			return ErrSSELineTooLong
		}
		s.metaLines = append(s.metaLines, line)
		return nil
	}

	if s.eventType == "endpoint" && s.eventBytes > maxSSELineBytes {
		return ErrSSELineTooLong
	}

	if strings.HasPrefix(core, "data:") {
		rawVal := strings.TrimPrefix(core, "data:")
		rawVal = strings.TrimPrefix(rawVal, " ")
		s.dataLines = append(s.dataLines, rawVal)
		return nil
	}

	s.metaLines = append(s.metaLines, line)
	return nil
}

func (s *sseEndpointRewriter) flushEvent(terminator string) error {
	defer s.resetEvent()

	if s.eventType == "endpoint" {
		if s.eventBytes > maxSSELineBytes {
			return ErrSSELineTooLong
		}
		if len(s.dataLines) == 0 {
			return fmt.Errorf("%w: endpoint event missing data", ErrSSRFBlocked)
		}
		if len(s.dataLines) > 1 {
			return fmt.Errorf("%w: multiline data in endpoint event rejected", ErrSSRFBlocked)
		}
		rewritten, err := RewriteEndpointURIWithAgent(s.dataLines[0], s.upstreamURL, s.urlAgentID, s.lineageRaw, s.serverName)
		if err != nil {
			return err
		}
		for _, l := range s.metaLines {
			s.buf.WriteString(l)
		}
		s.buf.WriteString("data: " + rewritten + "\n")
		if terminator != "" {
			s.buf.WriteString(terminator)
		}
		return nil
	}

	for _, l := range s.metaLines {
		s.buf.WriteString(l)
	}
	if len(s.dataLines) > 0 {
		joined := strings.Join(s.dataLines, "\n")
		outBytes := []byte(joined)
		if s.onPayload != nil {
			var err error
			outBytes, err = s.onPayload(outBytes)
			if err != nil {
				return err
			}
		}
		for _, dl := range strings.Split(string(outBytes), "\n") {
			s.buf.WriteString("data: " + dl + "\n")
		}
	}
	if terminator != "" {
		s.buf.WriteString(terminator)
	}
	return nil
}

func (s *sseEndpointRewriter) resetEvent() {
	s.eventType = ""
	s.metaLines = nil
	s.dataLines = nil
	s.eventBytes = 0
}
