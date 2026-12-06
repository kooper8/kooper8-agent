// Package transport maintains the single outbound connection to the backend.
//
// Security properties:
//   - Outbound only. Nothing listens for the backend; the cluster needs no
//     inbound firewall rules and the API server is never exposed.
//   - TLS 1.3 with mutual auth. The agent trusts ONLY the backend CA bundle it
//     was installed with (not the system roots), so a compromised public CA
//     cannot impersonate the backend.
//   - The client certificate is re-read from disk on every handshake, so a
//     rotated Secret (e.g. cert-manager) takes effect on the next reconnect
//     without a restart.
//   - The wire encoding is negotiated as a websocket subprotocol: v2
//     protobuf when the gateway supports it, v1 JSON otherwise (see
//     protocol/proto/kubeagent/v2/agent.proto).
//   - Honors HTTPS_PROXY via CONNECT, so it works behind corporate egress
//     proxies. TLS-intercepting proxies break mTLS by design; the customer
//     must exempt the backend host.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"time"

	"github.com/coder/websocket"

	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

const (
	maxInboundBytes   = 64 << 10 // commands are tiny; reject anything large
	pingInterval      = 20 * time.Second
	pingTimeout       = 10 * time.Second
	writeTimeout      = 15 * time.Second
	maxConcurrentCmds = 4
	minBackoff        = time.Second
	maxBackoff        = 60 * time.Second
)

type CommandHandler func(ctx context.Context, cmd protocol.SignedCommand) protocol.CommandResult

type Client struct {
	URL       string
	ClusterID string
	CertFile  string
	KeyFile   string
	CAFile    string
	// Certificate, if set, supplies the client cert (enrollment mode, where
	// the cert lives in memory and rotates). Otherwise CertFile/KeyFile are
	// read on every handshake.
	Certificate func() (*tls.Certificate, error)

	Outbox    *Outbox
	Hello     func() *pb.Hello // first frame on every connection
	OnConnect func()           // called after hello on each connect (e.g. send snapshot)
	OnCommand CommandHandler
	Log       *slog.Logger
}

// Run connects and reconnects until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	backoff := minBackoff
	for {
		started := time.Now()
		err := c.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(started) > maxBackoff {
			backoff = minBackoff // the connection was healthy for a while
		}
		// Full jitter avoids a thundering herd when the backend restarts
		// and thousands of agents reconnect at once.
		sleep := time.Duration(rand.Int64N(int64(backoff)))
		c.Log.Warn("backend connection lost, retrying", "err", err, "in", sleep.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (c *Client) session(ctx context.Context) error {
	httpClient, err := c.httpClient()
	if err != nil {
		return err
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, 20*time.Second)
	conn, _, err := websocket.Dial(dialCtx, c.URL, &websocket.DialOptions{
		HTTPClient:   httpClient,
		HTTPHeader:   http.Header{"X-Cluster-Id": []string{c.ClusterID}},
		Subprotocols: protocol.Subprotocols,
	})
	cancelDial()
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxInboundBytes)
	w := &wire{conn: conn, codec: protocol.CodecFor(conn.Subprotocol())}
	c.Log.Info("connected to backend", "url", c.URL, "protocol", w.codec.String())

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	// Hello is always the first frame, ahead of anything buffered in the outbox.
	if c.Hello != nil {
		if err := w.write(ctx, protocol.HelloFrame(c.Hello())); err != nil {
			return fmt.Errorf("hello: %w", err)
		}
	}
	if c.OnConnect != nil {
		c.OnConnect()
	}

	go c.writeLoop(ctx, cancel, w)
	go c.pingLoop(ctx, cancel, conn)
	c.readLoop(ctx, cancel, w)

	<-ctx.Done()
	return context.Cause(ctx)
}

func (c *Client) httpClient() (*http.Client, error) {
	caPEM, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read backend CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("backend CA file contains no certificates")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool, // pinned: system roots are NOT trusted
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c.Certificate != nil {
				return c.Certificate()
			}
			cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
			return &cert, err
		},
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   false, // websocket upgrade needs HTTP/1.1
	}}, nil
}

func (c *Client) writeLoop(ctx context.Context, cancel context.CancelCauseFunc, w *wire) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-c.Outbox.C():
			if err := w.write(ctx, msg); err != nil {
				// The message is lost; the snapshot on reconnect repairs state.
				cancel(fmt.Errorf("write: %w", err))
				return
			}
		}
	}
}

func (c *Client) pingLoop(ctx context.Context, cancel context.CancelCauseFunc, conn *websocket.Conn) {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, pcancel := context.WithTimeout(ctx, pingTimeout)
			err := conn.Ping(pctx)
			pcancel()
			if err != nil {
				cancel(fmt.Errorf("ping: %w", err))
				return
			}
		}
	}
}

func (c *Client) readLoop(ctx context.Context, cancel context.CancelCauseFunc, w *wire) {
	sem := make(chan struct{}, maxConcurrentCmds)
	for {
		_, data, err := w.conn.Read(ctx)
		if err != nil {
			cancel(fmt.Errorf("read: %w", err))
			return
		}
		f, err := w.codec.UnmarshalServer(data)
		if errors.Is(err, protocol.ErrUnknownType) {
			c.Log.Debug("ignoring unknown message from backend")
			continue
		}
		if err != nil {
			c.Log.Warn("ignoring malformed message from backend", "err", err)
			continue
		}
		cmd := f.GetCommand()
		if cmd == nil {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Log.Warn("too many commands in flight; rejecting")
			c.reply(ctx, w, protocol.CommandResult{Error: "agent busy"})
			continue
		}
		go func() {
			defer func() { <-sem }()
			// The verifier works on the v1 form: base64 of the exact signed
			// bytes, identical for both encodings.
			c.reply(ctx, w, c.OnCommand(ctx, protocol.SignedCommandToV1(cmd)))
		}()
	}
}

func (c *Client) reply(ctx context.Context, w *wire, res protocol.CommandResult) {
	if err := w.write(ctx, protocol.CommandResultFrame(res)); err != nil {
		c.Log.Error("failed to send command result", "id", res.ID, "err", err)
	}
}

// wire is one connection plus its negotiated encoding. Writes may come from
// several goroutines; coder/websocket serializes them.
type wire struct {
	conn  *websocket.Conn
	codec protocol.Codec
}

func (w *wire) write(ctx context.Context, f *pb.AgentFrame) error {
	msg, err := w.codec.MarshalAgent(f)
	if err != nil {
		return err
	}
	typ := websocket.MessageText
	if w.codec.Binary() {
		typ = websocket.MessageBinary
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return w.conn.Write(wctx, typ, msg)
}
