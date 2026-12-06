package commands

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// Limits of one read_logs call. Logs are fetched on demand for a person
// looking at one container, never streamed in bulk.
const (
	DefaultTailLines = 200
	MaxTailLines     = protocol.MaxLogTailLines
	MaxSinceSeconds  = protocol.MaxLogSinceSeconds
	// What the API server is asked for, at most.
	fetchLimitBytes = 2 << 20
	// What leaves the cluster, at most: the newest lines that fit.
	MaxOutputBytes = 256 << 10
	MaxLineBytes   = 4 << 10
)

// LogResult is read_logs' output.
type LogResult = protocol.LogResult

type logParams struct {
	container string
	tail      int64
	since     int64 // 0: no limit
	previous  bool
}

func parseLogParams(params map[string]string) (logParams, error) {
	lp := logParams{tail: DefaultTailLines}
	for k, v := range params {
		switch k {
		case "container":
			if errs := validation.IsDNS1123Label(v); len(errs) > 0 {
				return lp, fmt.Errorf("invalid container: %s", strings.Join(errs, "; "))
			}
			lp.container = v
		case "tailLines":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 || n > MaxTailLines {
				return lp, fmt.Errorf("params.tailLines must be 1-%d", MaxTailLines)
			}
			lp.tail = n
		case "sinceSeconds":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 || n > MaxSinceSeconds {
				return lp, fmt.Errorf("params.sinceSeconds must be 1-%d", MaxSinceSeconds)
			}
			lp.since = n
		case "previous":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return lp, errors.New("params.previous must be true or false")
			}
			lp.previous = b
		default:
			return lp, fmt.Errorf("unknown param %q", k)
		}
	}
	return lp, nil
}

// defaultContainer picks what kubectl logs picks: the annotated default
// container, else the only or first one.
func defaultContainer(pod *corev1.Pod) string {
	if c := pod.Annotations["kubectl.kubernetes.io/default-container"]; c != "" {
		return c
	}
	if len(pod.Spec.Containers) > 0 {
		return pod.Spec.Containers[0].Name
	}
	return ""
}

func readLogs(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if e.Redactor == nil {
		return "", errors.New("no redactor configured; refusing to read logs")
	}
	lp, err := parseLogParams(p.Params)
	if err != nil {
		return "", err
	}
	if lp.container == "" {
		pod, err := c.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			return "", err
		}
		lp.container = defaultContainer(pod)
	}
	opts := &corev1.PodLogOptions{
		Container:  lp.container,
		TailLines:  &lp.tail,
		Previous:   lp.previous,
		Timestamps: true,
		LimitBytes: ptr(int64(fetchLimitBytes)),
	}
	if lp.since > 0 {
		opts.SinceSeconds = &lp.since
	}
	stream, err := c.CoreV1().Pods(p.Namespace).GetLogs(p.Name, opts).Stream(ctx)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	raw, err := io.ReadAll(io.LimitReader(stream, fetchLimitBytes+1))
	if err != nil {
		return "", fmt.Errorf("reading logs: %w", err)
	}
	res := processLogs(raw, e.Redactor.Text)
	res.Container = lp.container
	out, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// processLogs redacts the whole text (a private key spans lines), cuts
// long lines, and keeps the newest lines that fit MaxOutputBytes.
func processLogs(raw []byte, redactText func(string) (string, int)) LogResult {
	var res LogResult
	if len(raw) > fetchLimitBytes {
		raw, res.Truncated = raw[:fetchLimitBytes], true
		// The cut may split a line (or a UTF-8 sequence): drop the partial
		// last line.
		if i := bytes.LastIndexByte(raw, '\n'); i >= 0 {
			raw = raw[:i+1]
		}
	}
	text, n := redactText(strings.ToValidUTF8(string(raw), "�"))
	res.Redacted = n

	var lines []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), len(text)+1)
	for sc.Scan() {
		line := sc.Text()
		if len(line) > MaxLineBytes {
			line = strings.ToValidUTF8(line[:MaxLineBytes], "") + " …[line cut]"
			res.Truncated = true
		}
		lines = append(lines, line)
	}
	// Newest last; keep from the end.
	size, start := 0, len(lines)
	for start > 0 && size+len(lines[start-1])+1 <= MaxOutputBytes {
		start--
		size += len(lines[start]) + 1
	}
	if start > 0 {
		res.Truncated = true
	}
	res.Lines = lines[start:]
	if res.Lines == nil {
		res.Lines = []string{}
	}
	return res
}

func ptr[T any](v T) *T { return &v }
