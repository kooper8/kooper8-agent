package commands

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kooper8/kooper8-protocol/protocol"
)

func debugExecutor(t *testing.T, pol Policy) (func(protocol.CommandPayload) protocol.CommandResult, *fake.Clientset) {
	t.Helper()
	v, priv := newVerifier(t)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "shop", UID: "pod-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "web:1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	host := pod.DeepCopy()
	host.Name, host.Spec.HostPID = "agent-x", true
	cs := fake.NewClientset(pod, host)
	dryRunLikeTheAPIServer(cs)
	// The agent may create RoleBindings, except in "locked".
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r := a.(k8stesting.CreateActionImpl).GetObject().(*authorizationv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = r.Spec.ResourceAttributes.Namespace != "locked" && r.Spec.ResourceAttributes.Resource == "rolebindings"
		return true, r, nil
	})
	e := &Executor{
		Verifier: v, Policy: pol,
		Clients: func(*protocol.Actor) (kubernetes.Interface, error) { return cs, nil },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return func(p protocol.CommandPayload) protocol.CommandResult {
		return e.Handle(context.Background(), sign(t, priv, p))
	}, cs
}

var debugOn = Policy{EnableWrite: true, EnableDebug: true, DebugImages: []string{"busybox:1.37"}, DebugMaxMinutes: 30}

func debugParams(mod func(map[string]string)) map[string]string {
	p := map[string]string{"image": "busybox:1.37", "target": "app", "minutes": "10", "user": "ana@example.com", "session": "abc123def"}
	if mod != nil {
		mod(p)
	}
	return p
}

func TestDebugRefusals(t *testing.T) {
	run, _ := debugExecutor(t, Policy{EnableWrite: true})
	if res := run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)); res.OK || !strings.Contains(res.Error, "ENABLE_DEBUG") {
		t.Fatalf("off: %+v", res)
	}
	imp := debugOn
	imp.ImpersonateActors = true
	if contains(imp.Tiers(), protocol.TierDebug) {
		t.Fatal("the debug tier under impersonation")
	}
	ns := debugOn
	ns.DebugNamespaces = []string{"other"}
	run, _ = debugExecutor(t, ns)
	if res := run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)); res.OK || !strings.Contains(res.Error, "DEBUG_NAMESPACES") {
		t.Fatalf("namespace: %+v", res)
	}
	run, _ = debugExecutor(t, debugOn)
	for want, c := range map[string]protocol.CommandPayload{
		"DEBUG_IMAGES":          contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["image"] = "alpine:3" }), nil),
		"DEBUG_MAX_MINUTES":     contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["minutes"] = "45" }), nil),
		"minutes must be 1-60":  contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["minutes"] = "600" }), nil),
		"system user":           contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["user"] = "system:admin" }), nil),
		"no user":               contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { delete(p, "user") }), nil),
		"no param":              contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["command"] = "rm -rf /" }), nil),
		`no container "db"`:     contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(func(p map[string]string) { p["target"] = "db" }), nil),
		"host's":                contract(protocol.ActionDebugPod, "shop", "agent-x", debugParams(nil), nil),
		"only as a change plan": contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), func(p *protocol.CommandPayload) { p.Plan = "" }),
	} {
		if res := run(c); res.OK || !strings.Contains(res.Error, want) {
			t.Errorf("%s: %+v", want, res)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestDebugSession(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	debugNow = func() time.Time { return t0 }
	t.Cleanup(func() { debugNow = time.Now })
	run, cs := debugExecutor(t, debugOn)
	ctx := context.Background()

	// The dry run changes nothing and says what would happen.
	m := decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), func(p *protocol.CommandPayload) { p.DryRun = true })))
	if d := m.Debug; d == nil || d.User != "ana@example.com" || d.Container != "kooper8-debug-abc123def" || d.Minutes != 10 ||
		!d.ExpiresAt.Equal(t0.Add(10*time.Minute)) || !strings.Contains(d.Attach, "kubectl attach -it -n shop web-1 -c kooper8-debug-abc123def") {
		t.Fatalf("report: %+v", m.Debug)
	}
	if _, err := cs.RbacV1().Roles("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err == nil {
		t.Fatal("the dry run granted access")
	}
	if p, _ := cs.CoreV1().Pods("shop").Get(ctx, "web-1", metav1.GetOptions{}); len(p.Spec.EphemeralContainers) != 0 {
		t.Fatal("the dry run added a container")
	}

	m = decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)))
	pod, _ := cs.CoreV1().Pods("shop").Get(ctx, "web-1", metav1.GetOptions{})
	if len(pod.Spec.EphemeralContainers) != 1 {
		t.Fatalf("ephemeral containers: %+v", pod.Spec.EphemeralContainers)
	}
	ec := pod.Spec.EphemeralContainers[0]
	sc := ec.SecurityContext
	if ec.Image != "busybox:1.37" || ec.TargetContainerName != "app" || strings.Join(ec.Command, " ") != "timeout -s KILL 600 sh" ||
		!ec.Stdin || !ec.TTY || len(ec.VolumeMounts) != 0 || len(ec.Env) != 0 ||
		*sc.RunAsUser != 65534 || !*sc.RunAsNonRoot || *sc.Privileged || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem ||
		len(sc.Capabilities.Drop) != 1 || len(sc.Capabilities.Add) != 0 {
		t.Fatalf("container: %+v %+v", ec, sc)
	}
	role, err := cs.RbacV1().Roles("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range role.Rules {
		if len(r.ResourceNames) != 1 || r.ResourceNames[0] != "web-1" {
			t.Fatalf("the role is not limited to the pod: %+v", role.Rules)
		}
		for _, v := range r.Verbs {
			if v != "get" && !(v == "create" && r.Resources[0] == "pods/attach") {
				t.Fatalf("verb %s on %v", v, r.Resources)
			}
		}
	}
	if role.Annotations[protocol.DebugExpiresAnnot] != "2026-12-03T10:10:00Z" {
		t.Fatalf("expiry: %v", role.Annotations)
	}
	b, err := cs.RbacV1().RoleBindings("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{})
	if err != nil || len(b.Subjects) != 1 || b.Subjects[0].Kind != "User" || b.Subjects[0].Name != "ana@example.com" || b.RoleRef.Kind != "Role" {
		t.Fatalf("binding: %+v %v", b, err)
	}
	// The same session again: refused.
	if res := run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)); res.OK {
		t.Fatal("a session twice")
	}

	// The reaper leaves it until it expires, then deletes it.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reapOnce(ctx, cs, "", log)
	if _, err := cs.RbacV1().Roles("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err != nil {
		t.Fatal("reaped before expiry")
	}
	debugNow = func() time.Time { return t0.Add(11 * time.Minute) }
	reapOnce(ctx, cs, "", log)
	if _, err := cs.RbacV1().Roles("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err == nil {
		t.Fatal("an expired role kept")
	}
	if _, err := cs.RbacV1().RoleBindings("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err == nil {
		t.Fatal("an expired binding kept")
	}
	// end_debug after expiry: nothing to do, and it says so.
	m = decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, nil)))
	if !m.Debug.Ended || !strings.Contains(m.Message, "already gone") || string(m.After) == "null" {
		t.Fatalf("end after expiry: %+v", m)
	}
}

func TestEndDebug(t *testing.T) {
	debugNow = func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { debugNow = time.Now })
	run, cs := debugExecutor(t, debugOn)
	ctx := context.Background()
	decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)))
	if res := run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def", "user": "x"}, nil)); res.OK {
		t.Fatal("end_debug with extra params")
	}
	if res := run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, func(p *protocol.CommandPayload) { p.ResourceVersion = "1" })); res.OK {
		t.Fatal("end_debug with a resourceVersion")
	}
	m := decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, func(p *protocol.CommandPayload) { p.DryRun = true })))
	if !strings.Contains(m.Message, "would end ana@example.com") {
		t.Fatalf("dry run: %s", m.Message)
	}
	if _, err := cs.RbacV1().Roles("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err != nil {
		t.Fatal("the dry run ended it")
	}
	m = decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, nil)))
	if !strings.Contains(m.Message, "can no longer attach") {
		t.Fatalf("end: %s", m.Message)
	}
	if _, err := cs.RbacV1().RoleBindings("shop").Get(ctx, "kooper8-debug-abc123def", metav1.GetOptions{}); err == nil {
		t.Fatal("binding kept")
	}
	// A role with the name that is not the session's is not touched.
	_, _ = cs.RbacV1().Roles("shop").Create(ctx, rbacRole("kooper8-debug-zzz999zzz"), metav1.CreateOptions{})
	if res := run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "zzz999zzz"}, nil)); res.OK {
		t.Fatal("deleted a role that is not a session's")
	}
}

func rbacRole(name string) *rbacv1.Role {
	return &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"}}
}

// dryRunLikeTheAPIServer: the fake stores dry-run writes; the API server
// does not. Writes with dryRun=All answer without being stored.
func dryRunLikeTheAPIServer(cs *fake.Clientset) {
	dry := func(o []string) bool { return len(o) == 1 && o[0] == metav1.DryRunAll }
	cs.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		switch a := a.(type) {
		case k8stesting.CreateActionImpl:
			if b, ok := a.GetObject().(*rbacv1.RoleBinding); ok {
				if _, err := cs.Tracker().Get(rbacv1.SchemeGroupVersion.WithResource("roles"), b.Namespace, b.RoleRef.Name); err != nil {
					return true, nil, err // the API server checks the bound Role
				}
			}
			return dry(a.GetCreateOptions().DryRun), a.GetObject(), nil
		case k8stesting.UpdateActionImpl:
			return dry(a.GetUpdateOptions().DryRun), a.GetObject(), nil
		case k8stesting.DeleteActionImpl:
			return dry(a.GetDeleteOptions().DryRun), nil, nil
		}
		return false, nil, nil
	})
}
