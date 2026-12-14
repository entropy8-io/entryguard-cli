package cmd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/entryguard-io/cli/internal/api"
	"github.com/entryguard-io/cli/internal/connect"
	"github.com/entryguard-io/cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	connectPort     int
	connectBind     string
	connectStdio    bool
	connectDuration string
	connectLabel    string
)

var connectCmd = &cobra.Command{
	Use:   "connect <tunnel>",
	Short: "Reach a tunnel's private target from any network, without whitelisting an IP",
	Long: `Opens a local port that leads to a tunnel's private target (a database, an SSH
host, an internal service). Each connection is signed with your session instead of
being matched against an IP allowlist, so it works on networks whose public address
keeps changing (mobile carriers, multi-exit proxies) and on shared addresses.

The command starts a session on that one tunnel, keeps running while you use it and
stops the session when you press Ctrl+C. Run "eg resources" to see the tunnels you
can open (type "tunnel").

With --stdio the tunnel is attached to stdin/stdout instead of a local port, which
is what ssh's ProxyCommand expects.`,
	Example: `  eg connect staging-db                     # listens on 127.0.0.1:<target port>
  eg connect staging-db --port 15432 --duration 2h
  psql -h 127.0.0.1 -p 15432 -U app appdb

  # ~/.ssh/config
  Host bastion
    ProxyCommand eg connect bastion-ssh --stdio`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		duration, err := api.ParseSessionDuration(connectDuration)
		if err != nil {
			return err
		}
		client, err := getClient()
		if err != nil {
			return err
		}
		// In --stdio mode stdout belongs to the tunnelled protocol: say everything on stderr
		say := output.Info
		if connectStdio {
			say = func(string, ...any) {}
		}

		name := args[0]
		req := &api.StartSessionRequest{Resources: []string{name}, Label: connectLabel}
		duration.Apply(req)
		say("Starting a session on %s...", name)
		session, err := client.StartSession(req)
		if err != nil {
			return err
		}
		stop := func() {
			if _, err := client.StopSession(session.ID); err != nil {
				fmt.Fprintf(os.Stderr, "Could not stop session %s: %v\n", session.ID[:8], err)
			}
		}

		token, err := tunnelToken(session, name)
		if err != nil {
			stop()
			return err
		}
		dialer := &connect.Dialer{URL: token.ConnectURL, Token: token.Token, UserAgent: "eg/" + rootCmd.Version}
		expires, err := time.Parse(time.RFC3339, session.ExpiresAt)
		if err != nil {
			expires = time.Now().Add(24 * time.Hour)
		}

		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)

		if connectStdio {
			ws, err := dialer.Dial()
			if err != nil {
				stop()
				return err
			}
			done := make(chan struct{})
			// Piped input is often finished before the answer is back: keep reading for a moment
			go func() { connect.Pipe(ws, os.Stdin, os.Stdout, time.Second, nil); close(done) }()
			select {
			case <-done:
			case <-signals:
			case <-time.After(time.Until(expires)):
			}
			_ = ws.Close()
			stop()
			return nil
		}

		ln, err := listenLocal(connectBind, connectPort, token.TargetPort, cmd.Flags().Changed("port"))
		if err != nil {
			stop()
			return err
		}
		output.Success("%s is reachable on %s (session %s, %s remaining)",
			token.ResourceName, ln.Addr(), session.ID[:8], output.FormatDuration(session.ExpiresAt))
		say("Press Ctrl+C to stop the session.")

		served := make(chan error, 1)
		go func() {
			served <- connect.Serve(ln, dialer, func(format string, a ...any) {
				fmt.Fprintf(os.Stderr, format+"\n", a...)
			})
		}()

		select {
		case err := <-served:
			if errors.Is(err, connect.ErrSessionEnded) {
				// Stopped by an admin or from another terminal: nothing left to stop
				return fmt.Errorf("the session has ended; run the command again to reconnect")
			}
			stop()
			return err
		case <-signals:
			_ = ln.Close()
			say("Stopping session %s...", session.ID[:8])
			stop()
			return nil
		case <-time.After(time.Until(expires)):
			_ = ln.Close()
			return fmt.Errorf("the session has expired; run the command again to reconnect")
		}
	},
}

// tunnelToken picks the token for the tunnel the session was started on.
func tunnelToken(session *api.Session, name string) (*api.AccessToken, error) {
	for i, t := range session.AccessTokens {
		if t.IsTunnel() && t.ConnectURL != "" && (strings.EqualFold(t.ResourceName, name) || t.ResourceID == name) {
			return &session.AccessTokens[i], nil
		}
	}
	for i, t := range session.AccessTokens {
		if t.IsTunnel() && t.ConnectURL != "" {
			return &session.AccessTokens[i], nil
		}
	}
	return nil, fmt.Errorf("%q is not a tunnel: eg connect works with resources of type \"tunnel\" (see: eg resources)", name)
}

// listenLocal binds the local port. Without --port it prefers the target's own port (5432 for a
// database stays 5432) and falls back to a free one when that is taken or privileged.
func listenLocal(bind string, port, targetPort int, explicit bool) (net.Listener, error) {
	if explicit {
		ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(port)))
		if err != nil {
			return nil, fmt.Errorf("cannot listen on %s:%d: %w", bind, port, err)
		}
		return ln, nil
	}
	if targetPort >= 1024 {
		if ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(targetPort))); err == nil {
			return ln, nil
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, "0"))
	if err != nil {
		return nil, fmt.Errorf("cannot open a local port on %s: %w", bind, err)
	}
	return ln, nil
}

func init() {
	connectCmd.Flags().IntVarP(&connectPort, "port", "p", 0, "Local port to listen on (default: the target's port, or a free one)")
	connectCmd.Flags().StringVar(&connectBind, "bind", "127.0.0.1", "Local address to listen on; anything but loopback lets others on your network use your session")
	connectCmd.Flags().BoolVar(&connectStdio, "stdio", false, "Attach the tunnel to stdin/stdout (for ssh ProxyCommand) instead of a local port")
	connectCmd.Flags().StringVar(&connectDuration, "duration", "", "Session length: hours (4, 4h) or minutes (15m, 1h30m); default: your org's default")
	connectCmd.Flags().StringVar(&connectLabel, "label", "eg connect", "Label shown in Session activity and the audit log")
	rootCmd.AddCommand(connectCmd)
}
