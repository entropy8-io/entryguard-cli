package cmd

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/entryguard-io/cli/internal/api"
)

func TestTunnelTokenPicksTheTunnelByNameOrID(t *testing.T) {
	session := &api.Session{AccessTokens: []api.AccessToken{
		{ResourceID: "r0", ResourceName: "admin-site", Token: "fwd", Type: "forward_auth"},
		{ResourceID: "r1", ResourceName: "Staging-DB", Token: "tun", Type: "tunnel", ConnectURL: "wss://edge.example.com/client/connect", TargetPort: 5432},
	}}
	for _, name := range []string{"staging-db", "r1"} {
		got, err := tunnelToken(session, name)
		if err != nil || got.Token != "tun" {
			t.Fatalf("%s: got %+v, %v", name, got, err)
		}
	}
}

func TestTunnelTokenExplainsANonTunnel(t *testing.T) {
	// A forward-auth policy, or a server that predates tunnel tokens (no type at all)
	for _, tokens := range [][]api.AccessToken{
		nil,
		{{ResourceID: "r0", ResourceName: "admin-site", Token: "fwd", Type: "forward_auth"}},
		{{ResourceID: "r0", ResourceName: "admin-site", Token: "fwd"}},
	} {
		_, err := tunnelToken(&api.Session{AccessTokens: tokens}, "admin-site")
		if err == nil || !strings.Contains(err.Error(), "is not a tunnel") {
			t.Fatalf("expected a not-a-tunnel error, got %v", err)
		}
	}
}

func TestListenLocalPrefersTheTargetPortAndFallsBack(t *testing.T) {
	// Find a free port to play the target's port
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	first, err := listenLocal("127.0.0.1", 0, target, false)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if got := first.Addr().(*net.TCPAddr).Port; got != target {
		t.Fatalf("expected the target port %d, got %d", target, got)
	}

	// Taken now: a second tunnel to the same kind of target gets a free port instead of an error
	second, err := listenLocal("127.0.0.1", 0, target, false)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got := second.Addr().(*net.TCPAddr).Port; got == target || got == 0 {
		t.Fatalf("expected another free port, got %d", got)
	}

	// An explicit --port that is taken is an error, never silently another port
	if _, err := listenLocal("127.0.0.1", target, target, true); err == nil ||
		!strings.Contains(err.Error(), strconv.Itoa(target)) {
		t.Fatalf("expected an error naming port %d, got %v", target, err)
	}

	// A privileged target port (ssh) is not attempted
	ssh, err := listenLocal("127.0.0.1", 0, 22, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ssh.Close()
	if got := ssh.Addr().(*net.TCPAddr).Port; got == 22 {
		t.Fatal("bound the privileged port")
	}
}
