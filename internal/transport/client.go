// Package transport keeps the agent's single outbound mTLS websocket to the
// backend. Only the installed backend CA is trusted, never the system roots.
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

	"github.com/oper8-live/oper8-agent/internal/metrics"

	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"

	"github.com/coder/websocket"
)

const (
	maxInboundBytes   = 64 << 10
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
	// Certificate supplies the enrolled in-memory cert; when nil, CertFile and
	// KeyFile are re-read on every handshake so a rotated Secret applies on reconnect.
	Certificate func() (*tls.Certificate, error)

	Outbox    *Outbox
	Hello     func() *pb.Hello
	OnConnect func()
	OnCommand CommandHandler
	Log       *slog.Logger
}

func (c *Client) Run(ctx context.Context) error {
	backoff := minBackoff
	for {
		started := time.Now()
		err := c.session(ctx)
		metrics.Connected.Set(0)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		metrics.ConnectFailures.Inc()
		if time.Since(started) > maxBackoff {
			backoff = minBackoff
		}
		// Full jitter: agents must not reconnect in lockstep after a backend restart.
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
	metrics.Connects.Inc()
	metrics.Connected.Set(1)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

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
		RootCAs:    pool,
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
		ForceAttemptHTTP2:   false,
	}}, nil
}

func (c *Client) writeLoop(ctx context.Context, cancel context.CancelCauseFunc, w *wire) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-c.Outbox.C():
			if err := w.write(ctx, msg); err != nil {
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
			// The verifier checks the exact signed bytes, which both encodings carry.
			c.reply(ctx, w, c.OnCommand(ctx, protocol.SignedCommandToV1(cmd)))
		}()
	}
}

func (c *Client) reply(ctx context.Context, w *wire, res protocol.CommandResult) {
	if err := w.write(ctx, protocol.CommandResultFrame(res)); err != nil {
		c.Log.Error("failed to send command result", "id", res.ID, "err", err)
	}
}

// wire is a connection and its negotiated encoding; coder/websocket serializes writes.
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
	if err := w.conn.Write(wctx, typ, msg); err != nil {
		return err
	}
	metrics.Sent()
	return nil
}
