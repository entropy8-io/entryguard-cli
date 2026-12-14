// Package connect is the client side of "eg connect": it carries a local TCP connection (or
// stdin/stdout) to a tunnel's private target over a WebSocket to the EntryGuard edge. The edge
// admits the WebSocket by a signed session token, so the address the client comes from does not
// matter and may change from one connection to the next.
package connect

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// ErrSessionEnded is returned when the edge refuses the token because the session was stopped or
// has expired; there is no point in trying further connections.
var ErrSessionEnded = errors.New("the session has ended")

// Dialer opens connections to one tunnel.
type Dialer struct {
	URL       string // wss://edge.entryguard.io/client/connect
	Token     string
	UserAgent string
}

// Dial opens one WebSocket, which stands for one TCP connection to the tunnel's target.
func (d *Dialer) Dial() (*websocket.Conn, error) {
	dialer := websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: 15 * time.Second,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+d.Token)
	if d.UserAgent != "" {
		header.Set("User-Agent", d.UserAgent)
	}
	ws, resp, err := dialer.Dial(d.URL, header)
	if err == nil {
		return ws, nil
	}
	if resp == nil {
		return nil, fmt.Errorf("could not reach %s: %w", hostOf(d.URL), err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrSessionEnded
	case http.StatusNotFound:
		return nil, errors.New("the edge does not know this tunnel (it may have been deleted)")
	case http.StatusServiceUnavailable, http.StatusBadGateway:
		return nil, errors.New("the tunnel's agent is offline")
	case http.StatusTooManyRequests:
		return nil, errors.New("too many open connections on this tunnel")
	default:
		return nil, fmt.Errorf("the edge refused the connection (HTTP %d)", resp.StatusCode)
	}
}

func hostOf(url string) string {
	rest := url
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// Pipe copies bytes between the WebSocket and a local stream until either side ends, then closes
// both. Every binary message is a chunk of the byte stream.
//
// drain is how long to keep receiving after the local input has ended, counted from the last byte
// that arrived: zero for a TCP connection (its end is the end), a moment for piped stdin, where
// the input is often finished before the answer has come back.
func Pipe(ws *websocket.Conn, in io.Reader, out io.Writer, drain time.Duration, closeLocal func()) {
	var once sync.Once
	finish := func() {
		once.Do(func() {
			_ = ws.Close()
			if closeLocal != nil {
				closeLocal()
			}
		})
	}
	done := make(chan struct{}, 2)
	var lastReceived atomic.Int64

	// local → edge
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if drain > 0 {
					lastReceived.Store(time.Now().UnixNano())
					for {
						quiet := time.Since(time.Unix(0, lastReceived.Load()))
						if quiet >= drain {
							break
						}
						time.Sleep(drain - quiet)
					}
				}
				// Local side is done: say goodbye so the target sees a clean close
				_ = ws.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(2*time.Second))
				return
			}
		}
	}()

	// edge → local
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			messageType, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if messageType != websocket.BinaryMessage {
				continue
			}
			lastReceived.Store(time.Now().UnixNano())
			if _, err := out.Write(data); err != nil {
				return
			}
		}
	}()

	<-done
	finish()
}

// Serve accepts local connections and carries each one through its own WebSocket. It returns when
// the listener is closed, or with ErrSessionEnded once the edge says the session is over.
func Serve(ln net.Listener, d *Dialer, logf func(format string, args ...any)) error {
	ended := make(chan struct{})
	var endOnce sync.Once
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ended:
				return ErrSessionEnded
			default:
				return nil // listener closed by the caller
			}
		}
		go func() {
			ws, err := d.Dial()
			if err != nil {
				_ = conn.Close()
				if errors.Is(err, ErrSessionEnded) {
					endOnce.Do(func() {
						close(ended)
						_ = ln.Close()
					})
					return
				}
				logf("connection from %s failed: %v", conn.RemoteAddr(), err)
				return
			}
			Pipe(ws, conn, conn, 0, func() { _ = conn.Close() })
		}()
	}
}
