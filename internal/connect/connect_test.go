package connect

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

// fakeEdge answers /client/connect like the edge: a bearer token check, then every binary message
// comes back in upper case. status, when set, refuses the handshake with that HTTP status.
type fakeEdge struct {
	server *httptest.Server
	status atomic.Int32
	conns  atomic.Int32
	tokens chan string
}

func newFakeEdge(t *testing.T) *fakeEdge {
	t.Helper()
	f := &fakeEdge{tokens: make(chan string, 16)}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := f.status.Load(); status != 0 {
			http.Error(w, "refused", int(status))
			return
		}
		f.tokens <- strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		f.conns.Add(1)
		for {
			messageType, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if messageType == websocket.BinaryMessage {
				if string(data) == "quit\n" {
					return // the target hangs up
				}
				_ = ws.WriteMessage(websocket.BinaryMessage, bytes.ToUpper(data))
			}
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeEdge) dialer() *Dialer {
	return &Dialer{URL: "ws" + strings.TrimPrefix(f.server.URL, "http") + "/client/connect", Token: "tok-1"}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func exchange(t *testing.T, conn net.Conn, line string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("no reply through the tunnel: %v", err)
	}
	return strings.TrimSpace(reply)
}

func TestALocalConnectionReachesTheTargetWithTheToken(t *testing.T) {
	edge := newFakeEdge(t)
	ln := listen(t)
	go Serve(ln, edge.dialer(), t.Logf)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := exchange(t, conn, "select 1"); got != "SELECT 1" {
		t.Fatalf("got %q", got)
	}
	if got := <-edge.tokens; got != "tok-1" {
		t.Fatalf("edge saw token %q", got)
	}

	// Every local connection is its own connection to the edge
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got := exchange(t, second, "again"); got != "AGAIN" {
		t.Fatalf("got %q", got)
	}
	if edge.conns.Load() != 2 {
		t.Fatalf("expected 2 edge connections, got %d", edge.conns.Load())
	}
}

func TestTheLocalConnectionClosesWhenTheTargetHangsUp(t *testing.T) {
	edge := newFakeEdge(t)
	ln := listen(t)
	go Serve(ln, edge.dialer(), t.Logf)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("quit\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected the local connection to be closed, got %v", err)
	}
}

func TestServeStopsOnceTheSessionHasEnded(t *testing.T) {
	edge := newFakeEdge(t)
	edge.status.Store(http.StatusForbidden)
	ln := listen(t)
	result := make(chan error, 1)
	go func() { result <- Serve(ln, edge.dialer(), t.Logf) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case err := <-result:
		if !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve kept running after the edge refused the session")
	}
}

func TestATemporaryRefusalClosesThatConnectionAndKeepsListening(t *testing.T) {
	edge := newFakeEdge(t)
	edge.status.Store(http.StatusServiceUnavailable)
	ln := listen(t)
	var logged atomic.Value
	go Serve(ln, edge.dialer(), func(format string, args ...any) { logged.Store(format) })

	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_ = first.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := first.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected the refused connection to be closed, got %v", err)
	}
	if logged.Load() == nil {
		t.Fatal("the reason was not reported")
	}

	// The agent comes back
	edge.status.Store(0)
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got := exchange(t, second, "back"); got != "BACK" {
		t.Fatalf("got %q", got)
	}
}

func TestDialExplainsRefusals(t *testing.T) {
	edge := newFakeEdge(t)
	cases := map[int]string{
		http.StatusUnauthorized:       "session has ended",
		http.StatusForbidden:          "session has ended",
		http.StatusNotFound:           "does not know this tunnel",
		http.StatusServiceUnavailable: "agent is offline",
		http.StatusTooManyRequests:    "too many open connections",
		http.StatusTeapot:             "HTTP 418",
	}
	for status, want := range cases {
		edge.status.Store(int32(status))
		_, err := edge.dialer().Dial()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("HTTP %d: expected %q, got %v", status, want, err)
		}
	}

	unreachable := &Dialer{URL: "ws://127.0.0.1:1/client/connect", Token: "t"}
	if _, err := unreachable.Dial(); err == nil || !strings.Contains(err.Error(), "could not reach 127.0.0.1:1") {
		t.Errorf("expected an unreachable error naming the host, got %v", err)
	}
}

func TestPipeDeliversTheAnswerToInputThatHasAlreadyEnded(t *testing.T) {
	// printf 'query\n' | eg connect db --stdio: stdin is at EOF before the answer is back
	edge := newFakeEdge(t)
	ws, err := edge.dialer().Dial()
	if err != nil {
		t.Fatal(err)
	}
	var out safeBuffer
	done := make(chan struct{})
	go func() { Pipe(ws, strings.NewReader("ssh-2.0\n"), &out, 300*time.Millisecond, nil); close(done) }()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Pipe did not return once the answer had stopped coming")
	}
	if out.String() != "SSH-2.0\n" {
		t.Fatalf("stdout got %q", out.String())
	}
}

func TestPipeWithoutDrainEndsWithTheLocalSide(t *testing.T) {
	edge := newFakeEdge(t)
	ws, err := edge.dialer().Dial()
	if err != nil {
		t.Fatal(err)
	}
	in, feed := io.Pipe()
	var out safeBuffer
	done := make(chan struct{})
	go func() { Pipe(ws, in, &out, 0, nil); close(done) }()

	_, _ = feed.Write([]byte("ssh-2.0\n"))
	deadline := time.Now().Add(3 * time.Second)
	for out.String() != "SSH-2.0\n" {
		if time.Now().After(deadline) {
			t.Fatalf("stdout got %q", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = feed.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Pipe did not return after the local side closed")
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
