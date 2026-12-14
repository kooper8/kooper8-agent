package commands

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/oper8-live/oper8-protocol/protocol"
)

const (
	maxHelmRevisions = 50
	// maxReleaseBytes caps a decompressed release record (gzip bomb guard).
	maxReleaseBytes = 32 << 20
	maxHistoryBytes = 1 << 20
	maxValueChanges = 500
	maxDiffCells    = 4_000_000
	hiddenValue     = protocol.HelmHiddenValue
	maxFileBytes    = 512 << 10
	maxFilesBytes   = 8 << 20
)

// lastApplied is dropped: it holds a full copy of the object, Secret data included.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// helmRelease is the part of Helm's release record the agent reads.
type helmRelease struct {
	Version int `json:"version"`
	Info    struct {
		Status       string `json:"status"`
		Description  string `json:"description"`
		LastDeployed string `json:"last_deployed"`
	} `json:"info"`
	Chart struct {
		Metadata struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			AppVersion string `json:"appVersion"`
		} `json:"metadata"`
	} `json:"chart"`
	Config   map[string]any `json:"config"`
	Manifest string         `json:"manifest"`
	Hooks    []struct {
		Path     string `json:"path"`
		Manifest string `json:"manifest"`
	} `json:"hooks"`
}

type renderedObject struct {
	ref    protocol.HelmObject
	source string
	yaml   string // sanitized and redacted
	// data holds ConfigMap/Secret values for change detection; never sent.
	data map[string]string
}

type decodedRevision struct {
	rel     helmRelease
	objects map[string]renderedObject
	order   []string
	values  map[string]any
	files   []renderedObject
	hooks   []renderedObject
}

func helmHistory(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if !e.Policy.EnableHelmHistory {
		return "", errors.New("reading Helm release history is disabled on this cluster (install the agent with collect.helmHistory=true)")
	}
	revision := 0
	for k, v := range p.Params {
		n, err := strconv.Atoi(v)
		if k != "revision" || err != nil || n <= 0 {
			return "", errors.New("helm_history takes only revision, a positive number")
		}
		revision = n
	}
	if e.Redactor == nil {
		return "", errors.New("helm_history needs the redactor")
	}
	secrets, err := releaseSecrets(ctx, c, p.Namespace, p.Name)
	if err != nil {
		return "", err
	}
	if revision > 0 {
		return revisionFiles(p.Namespace, p.Name, revision, secrets, e)
	}

	out := protocol.HelmHistory{Namespace: p.Namespace, Release: p.Name, Revisions: []protocol.HelmRevisionChanges{}}
	var first, prev *decodedRevision
	for _, s := range secrets {
		d, err := decodeRevision(s.data, e)
		if err != nil {
			out.Undecodable = append(out.Undecodable, s.rev)
			continue
		}
		d.rel.Version = s.rev
		rc := protocol.HelmRevisionChanges{
			Revision: s.rev, Status: d.rel.Info.Status, Description: d.rel.Info.Description,
			Chart: d.rel.Chart.Metadata.Name, ChartVersion: d.rel.Chart.Metadata.Version, AppVersion: d.rel.Chart.Metadata.AppVersion,
		}
		if t, err := time.Parse(time.RFC3339Nano, d.rel.Info.LastDeployed); err == nil {
			t = t.UTC()
			rc.UpdatedAt = &t
		}
		if prev == nil {
			first = d
			rc.Objects = []protocol.HelmObject{}
			for _, k := range d.order {
				rc.Objects = append(rc.Objects, d.objects[k].ref)
			}
		} else {
			ch := compareRevisions(prev, d)
			rc.Changes = &ch
		}
		out.Revisions = append(out.Revisions, rc)
		prev = d
	}
	if first != nil && prev != first {
		ch := compareRevisions(first, prev)
		out.Overall = &ch
	}
	return fitHistory(&out)
}

type storedRevision struct {
	rev  int
	data []byte
}

// releaseSecrets returns the newest maxHelmRevisions release Secrets, oldest first.
func releaseSecrets(ctx context.Context, c kubernetes.Interface, namespace, name string) ([]storedRevision, error) {
	list, err := c.CoreV1().Secrets(namespace).List(ctx, metav1.ListOptions{LabelSelector: "owner=helm,name=" + name})
	if err != nil {
		if apierrors.IsForbidden(err) {
			return nil, errors.New("the agent may not list Secrets in " + namespace + " (install it with collect.helmHistory=true)")
		}
		return nil, fmt.Errorf("list release secrets: %w", err)
	}
	var secrets []storedRevision
	for _, s := range list.Items {
		rev, err := strconv.Atoi(s.Labels["version"])
		if err != nil || rev <= 0 {
			continue
		}
		secrets = append(secrets, storedRevision{rev, s.Data["release"]})
	}
	if len(secrets) == 0 {
		return nil, fmt.Errorf("no Helm release %s/%s (or it is not stored in Secrets)", namespace, name)
	}
	slices.SortFunc(secrets, func(a, b storedRevision) int { return a.rev - b.rev })
	if len(secrets) > maxHelmRevisions {
		secrets = secrets[len(secrets)-maxHelmRevisions:]
	}
	return secrets, nil
}

// revisionFiles returns one revision's files and the previous decodable revision's.
func revisionFiles(namespace, name string, revision int, secrets []storedRevision, e *Executor) (string, error) {
	i := slices.IndexFunc(secrets, func(s storedRevision) bool { return s.rev == revision })
	if i < 0 {
		return "", fmt.Errorf("revision %d of %s/%s is not kept", revision, namespace, name)
	}
	d, err := decodeRevision(secrets[i].data, e)
	if err != nil {
		return "", fmt.Errorf("revision %d could not be read: %w", revision, err)
	}
	out := protocol.HelmRevisionFiles{Namespace: namespace, Release: name, Revision: revision, Files: filesOf(d)}
	for j := i - 1; j >= 0; j-- {
		if pd, err := decodeRevision(secrets[j].data, e); err == nil {
			out.Previous, out.PreviousFiles = secrets[j].rev, filesOf(pd)
			break
		}
	}
	b, err := json.Marshal(out)
	if err != nil || len(b) <= maxFilesBytes {
		return string(b), err
	}
	for j := range out.PreviousFiles {
		out.PreviousFiles[j].Content, out.PreviousFiles[j].Omitted = "", true
	}
	if b, err = json.Marshal(out); err != nil || len(b) <= maxFilesBytes {
		return string(b), err
	}
	return "", fmt.Errorf("revision %d's files are larger than %d MiB", revision, maxFilesBytes>>20)
}

// filesOf lays a revision out as files: values with every leaf hidden, then templates, then hooks.
func filesOf(d *decodedRevision) []protocol.HelmFile {
	vals, _ := yaml.Marshal(hideValues(d.rel.Config))
	if d.rel.Config == nil {
		vals = []byte("{}\n")
	}
	files := []protocol.HelmFile{{Path: "values-prod.yaml", Content: string(vals)}}
	group := func(objs []renderedObject, hook bool) {
		byPath := map[string]int{}
		start := len(files)
		for _, o := range objs {
			path := o.source
			if path == "" {
				path = "manifest/" + strings.ToLower(o.ref.Kind) + "-" + o.ref.Name + ".yaml"
			}
			k, ok := byPath[path]
			if !ok {
				k = len(files)
				byPath[path] = k
				files = append(files, protocol.HelmFile{Path: path, Hook: hook})
			}
			f := &files[k]
			if f.Content != "" {
				f.Content += "---\n"
			}
			f.Content += o.yaml
			f.Objects = append(f.Objects, o.ref)
		}
		slices.SortFunc(files[start:], func(a, b protocol.HelmFile) int { return strings.Compare(a.Path, b.Path) })
	}
	group(d.files, false)
	group(d.hooks, true)
	for i := range files {
		if len(files[i].Content) > maxFileBytes {
			files[i].Content, files[i].Omitted = "", true
		}
	}
	return files
}

func hideValues(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			out[k] = hideValues(c)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			out[i] = hideValues(c)
		}
		return out
	case nil:
		return nil
	}
	return hiddenValue
}

func fitHistory(h *protocol.HelmHistory) (string, error) {
	b, err := json.Marshal(h)
	if err != nil || len(b) <= maxHistoryBytes {
		return string(b), err
	}
	h.Truncated = true
	for i := range h.Revisions {
		if c := h.Revisions[i].Changes; c != nil {
			for j := range c.Objects {
				c.Objects[j].Diff = ""
			}
		}
	}
	if b, err = json.Marshal(h); err != nil || len(b) <= maxHistoryBytes {
		return string(b), err
	}
	if h.Overall != nil {
		for j := range h.Overall.Objects {
			h.Overall.Objects[j].Diff = ""
		}
	}
	b, err = json.Marshal(h)
	return string(b), err
}

// decodeRevision decodes a release record: base64 of usually gzipped JSON.
func decodeRevision(raw []byte, e *Executor) (*decodedRevision, error) {
	if len(raw) == 0 {
		return nil, errors.New("no release data")
	}
	b, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b, 0x08}) {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if b, err = io.ReadAll(io.LimitReader(zr, maxReleaseBytes+1)); err != nil {
			return nil, err
		}
		if len(b) > maxReleaseBytes {
			return nil, errors.New("release record too large")
		}
	}
	d := &decodedRevision{objects: map[string]renderedObject{}, values: map[string]any{}}
	if err := json.Unmarshal(b, &d.rel); err != nil {
		return nil, err
	}
	flattenValues("", d.rel.Config, d.values)
	d.files = renderManifest(d.rel.Manifest, e)
	for _, h := range d.rel.Hooks {
		for _, o := range renderManifest(h.Manifest, e) {
			if o.source == "" {
				o.source = h.Path
			}
			d.hooks = append(d.hooks, o)
		}
	}
	for _, o := range d.files {
		key := o.ref.Kind + "/" + o.ref.Namespace + "/" + o.ref.Name
		if _, dup := d.objects[key]; dup {
			continue
		}
		d.objects[key] = o
		d.order = append(d.order, key)
	}
	slices.Sort(d.order)
	return d, nil
}

var (
	docSeparator = regexp.MustCompile(`(?m)^---[ \t]*$`)
	sourceLine   = regexp.MustCompile(`(?m)^# Source: (\S+)[ \t]*$`)
)

// renderManifest splits a manifest into objects with ConfigMap and Secret
// values hidden and everything else redacted.
func renderManifest(manifest string, e *Executor) []renderedObject {
	var out []renderedObject
	for _, doc := range docSeparator.Split(manifest, -1) {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var obj map[string]any
		if yaml.Unmarshal([]byte(doc), &obj) != nil || obj == nil {
			continue
		}
		kind, _ := obj["kind"].(string)
		meta, _ := obj["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if kind == "" || name == "" {
			continue
		}
		ns, _ := meta["namespace"].(string)
		if ann, ok := meta["annotations"].(map[string]any); ok {
			delete(ann, lastApplied)
			if len(ann) == 0 {
				delete(meta, "annotations")
			}
		}
		o := renderedObject{ref: protocol.HelmObject{Kind: kind, Namespace: ns, Name: name}}
		if m := sourceLine.FindStringSubmatch(doc); m != nil {
			o.source = m[1]
		}
		var fields []string
		switch kind {
		case "Secret":
			fields = []string{"data", "stringData"}
		case "ConfigMap":
			fields = []string{"data", "binaryData"}
		}
		// Hidden data is appended after redaction so the redactor never rewrites the placeholders.
		hidden := map[string]any{}
		for _, f := range fields {
			m, ok := obj[f].(map[string]any)
			if !ok {
				continue
			}
			if o.data == nil {
				o.data = map[string]string{}
			}
			for k, v := range m {
				o.data[k] = fmt.Sprint(v)
				m[k] = hiddenValue
			}
			hidden[f] = m
			delete(obj, f)
		}
		b, err := yaml.Marshal(obj)
		if err != nil {
			continue
		}
		o.yaml, _ = e.Redactor.Text(string(b))
		if len(hidden) > 0 {
			hb, err := yaml.Marshal(hidden)
			if err != nil {
				continue
			}
			o.yaml += string(hb)
		}
		out = append(out, o)
	}
	return out
}

// flattenValues lists leaves by path, such as a.b and a.list[0].c.
func flattenValues(prefix string, v any, out map[string]any) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 && prefix != "" {
			out[prefix] = t
		}
		for k, c := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flattenValues(p, c, out)
		}
	case []any:
		if len(t) == 0 {
			out[prefix] = t
		}
		for i, c := range t {
			flattenValues(prefix+"["+strconv.Itoa(i)+"]", c, out)
		}
	default:
		if prefix != "" {
			out[prefix] = t
		}
	}
}

func compareRevisions(a, b *decodedRevision) protocol.HelmChanges {
	ch := protocol.HelmChanges{From: a.rel.Version, To: b.rel.Version, Values: []protocol.HelmValueChange{}, Objects: []protocol.HelmObjectChange{}}

	paths := map[string]bool{}
	for p := range a.values {
		paths[p] = true
	}
	for p := range b.values {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	slices.Sort(sorted)
	for _, p := range sorted {
		av, inA := a.values[p]
		bv, inB := b.values[p]
		var c string
		switch {
		case !inA:
			c = protocol.HelmAdded
		case !inB:
			c = protocol.HelmRemoved
		case !reflect.DeepEqual(av, bv):
			c = protocol.HelmChanged
		default:
			continue
		}
		if len(ch.Values) == maxValueChanges {
			break
		}
		ch.Values = append(ch.Values, protocol.HelmValueChange{Path: p, Change: c})
	}

	keys := slices.Clone(a.order)
	for _, k := range b.order {
		if _, ok := a.objects[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		ao, inA := a.objects[k]
		bo, inB := b.objects[k]
		oc := protocol.HelmObjectChange{}
		switch {
		case !inA:
			oc.HelmObject, oc.Change = bo.ref, protocol.HelmAdded
		case !inB:
			oc.HelmObject, oc.Change = ao.ref, protocol.HelmRemoved
		default:
			oc.HelmObject, oc.Change = bo.ref, protocol.HelmChanged
			oc.HiddenKeys = changedDataKeys(ao.data, bo.data)
			if ao.yaml == bo.yaml && len(oc.HiddenKeys) == 0 {
				continue
			}
		}
		oc.Diff = unifiedDiff(ao.yaml, bo.yaml, fmt.Sprintf("revision %d", a.rel.Version), fmt.Sprintf("revision %d", b.rel.Version))
		ch.Objects = append(ch.Objects, oc)
	}
	return ch
}

// changedDataKeys lists keys present in both whose values differ.
func changedDataKeys(a, b map[string]string) []string {
	var out []string
	for k, av := range a {
		if bv, ok := b[k]; ok && av != bv {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func unifiedDiff(a, b, nameA, nameB string) string {
	if a == b {
		return ""
	}
	al, bl := splitLines(a), splitLines(b)
	ops := diffLines(al, bl)
	const ctx = 3
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", nameA, nameB)
	for i := 0; i < len(ops); {
		if ops[i].op == ' ' {
			i++
			continue
		}
		start := max(i-ctx, 0)
		end := i
		for end < len(ops) {
			if ops[end].op != ' ' {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].op == ' ' {
				run++
			}
			if run == len(ops) || run-end > 2*ctx {
				break
			}
			end = run
		}
		end = min(end+ctx, len(ops))
		aStart, bStart, aLen, bLen := ops[start].a+1, ops[start].b+1, 0, 0
		for _, o := range ops[start:end] {
			if o.op != '+' {
				aLen++
			}
			if o.op != '-' {
				bLen++
			}
		}
		if aLen == 0 {
			aStart--
		}
		if bLen == 0 {
			bStart--
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", aStart, aLen, bStart, bLen)
		for _, o := range ops[start:end] {
			sb.WriteByte(o.op)
			sb.WriteString(o.line)
			sb.WriteByte('\n')
		}
		i = end
	}
	return sb.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

type diffOp struct {
	op   byte
	line string
	a, b int
}

// diffLines is an LCS line diff; inputs over maxDiffCells show as removed then added.
func diffLines(a, b []string) []diffOp {
	var ops []diffOp
	if len(a)*len(b) > maxDiffCells {
		for i, l := range a {
			ops = append(ops, diffOp{'-', l, i, 0})
		}
		for j, l := range b {
			ops = append(ops, diffOp{'+', l, len(a), j})
		}
		return ops
	}
	n, m := len(a), len(b)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			ops = append(ops, diffOp{' ', a[i], i, j})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, diffOp{'-', a[i], i, j})
			i++
		default:
			ops = append(ops, diffOp{'+', b[j], i, j})
			j++
		}
	}
	return ops
}
