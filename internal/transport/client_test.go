package transport

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"

	"github.com/coder/websocket"
)

// fakeGateway accepts one agent, offering the given subprotocols (nil acts
// like a gateway built before v2), sends one command and reports what it saw.
type seen struct {
	subprotocol string
	msgType     websocket.MessageType
	hello       *pb.Hello
	result      *pb.CommandResult
}

func runAgainst(t *testing.T, offer []string) seen {
	t.Helper()
	out := make(chan seen, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: offer})
		if err != nil {
			return
		}
		defer c.CloseNow()
		codec := protocol.CodecFor(c.Subprotocol())
		var s seen
		s.subprotocol = c.Subprotocol()
		typ, data, err := c.Read(r.Context())
		if err != nil {
			return
		}
		s.msgType = typ
		f, err := codec.UnmarshalAgent(data)
		if err != nil {
			t.Errorf("hello: %v", err)
			return
		}
		s.hello = f.GetHello()
		cmd, _ := codec.MarshalServer(&pb.ServerFrame{Msg: &pb.ServerFrame_Command{Command: &pb.SignedCommand{Payload: []byte("p"), Signature: []byte("s")}}})
		mt := websocket.MessageText
		if codec.Binary() {
			mt = websocket.MessageBinary
		}
		if err := c.Write(r.Context(), mt, cmd); err != nil {
			return
		}
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if f, err := codec.UnmarshalAgent(data); err == nil && f.GetCommandResult() != nil {
				s.result = f.GetCommandResult()
				out <- s
				return
			}
		}
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl := &Client{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https"), ClusterID: "c1", CAFile: caFile,
		Certificate: func() (*tls.Certificate, error) { return &tls.Certificate{}, nil },
		Outbox:      NewOutbox(4),
		Hello:       func() *pb.Hello { return &pb.Hello{ClusterId: "c1", AgentVersion: "test"} },
		OnCommand: func(_ context.Context, sc protocol.SignedCommand) protocol.CommandResult {
			// The handler always sees v1 base64, whichever encoding carried it.
			if sc.Payload != "cA==" || sc.Signature != "cw==" {
				return protocol.CommandResult{ID: "x", Error: "bad payload " + sc.Payload}
			}
			return protocol.CommandResult{ID: "x", OK: true}
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	go cl.Run(ctx)
	select {
	case s := <-out:
		return s
	case <-ctx.Done():
		t.Fatal("no command result")
		return seen{}
	}
}

func TestNegotiatesV2WithNewGateway(t *testing.T) {
	s := runAgainst(t, protocol.Subprotocols)
	if s.subprotocol != protocol.SubprotocolV2 || s.msgType != websocket.MessageBinary {
		t.Fatalf("negotiated %q, message type %v", s.subprotocol, s.msgType)
	}
	if s.hello.GetClusterId() != "c1" || !s.result.GetOk() {
		t.Fatalf("hello %v result %v", s.hello, s.result)
	}
}

func TestFallsBackToV1WithOldGateway(t *testing.T) {
	s := runAgainst(t, nil)
	if s.subprotocol != "" || s.msgType != websocket.MessageText {
		t.Fatalf("negotiated %q, message type %v", s.subprotocol, s.msgType)
	}
	if s.hello.GetClusterId() != "c1" || !s.result.GetOk() {
		t.Fatalf("hello %v result %v", s.hello, s.result)
	}
}

func TestV1OnlyGateway(t *testing.T) {
	s := runAgainst(t, []string{protocol.SubprotocolV1})
	if s.subprotocol != protocol.SubprotocolV1 || s.msgType != websocket.MessageText || !s.result.GetOk() {
		t.Fatalf("negotiated %q, type %v, result %v", s.subprotocol, s.msgType, s.result)
	}
}
