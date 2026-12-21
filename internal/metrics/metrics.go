// Package metrics is the agent's Prometheus metrics: its own registry, served
// only when METRICS_ADDR is set. Labels are bounded (action names, results);
// nothing from the cluster's objects ends up in a metric.
package metrics

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Command results.
const (
	Executed = "executed" // ran and succeeded
	Failed   = "failed"   // ran (or tried) and the API server said no
	Rejected = "rejected" // never ran: bad signature, replay, expired, not the leader
	Denied   = "denied"   // never ran: the agent's policy forbids it
)

var Registry = prometheus.NewRegistry()

var (
	Connected = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kooper8_agent_backend_connected",
		Help: "1 while the agent holds a connection to the backend.",
	})
	Connects = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kooper8_agent_backend_connects_total",
		Help: "Connections made to the backend; more than one means reconnects.",
	})
	ConnectFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kooper8_agent_backend_connection_errors_total",
		Help: "Connections that failed or were lost.",
	})
	FramesSent = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kooper8_agent_frames_sent_total",
		Help: "Frames (state, events, metrics, results) sent to the backend.",
	})
	LastSent = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kooper8_agent_last_frame_sent_timestamp_seconds",
		Help: "When the last frame reached the backend: with a growing outbox, how far the stream lags.",
	})
	Commands = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kooper8_agent_commands_total",
		Help: "Commands by action and result: executed, failed, rejected (signature, replay, expiry, not leader) or denied (policy).",
	}, []string{"action", "result"})
)

func init() {
	Registry.MustRegister(Connected, Connects, ConnectFailures, FramesSent, LastSent, Commands,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
}

// Outbox registers the outbox's depth and drops, read on each scrape.
func Outbox(depth func() int, dropped func() uint64) {
	Registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "kooper8_agent_outbox_frames",
			Help: "Frames queued for the backend.",
		}, func() float64 { return float64(depth()) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "kooper8_agent_outbox_dropped_total",
			Help: "State frames dropped because the outbox was full; the next snapshot repairs them. Command results are never dropped.",
		}, func() float64 { return float64(dropped()) }),
	)
}

// Sent records a frame delivered to the backend.
func Sent() {
	FramesSent.Inc()
	LastSent.Set(float64(time.Now().Unix()))
}

// Handler serves the registry.
func Handler() http.Handler {
	return promhttp.HandlerFor(Registry, promhttp.HandlerOpts{})
}
