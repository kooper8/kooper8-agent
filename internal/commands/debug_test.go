package commands

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var debugOn = Policy{EnableWrite: true, EnableDebug: true, DebugImages: []string{"busybox:1.37"}, DebugMaxMinutes: 30}

func TestDebugRefusals(t *testing.T) {
	run, _ := debugExecutor(t, Policy{EnableWrite: true})
	res := run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil))
	require.False(t, res.OK, "off")
	require.Contains(t, res.Error, "ENABLE_DEBUG", "off")
	imp := debugOn
	imp.ImpersonateActors = true
	require.NotContains(t, imp.Tiers(), protocol.TierDebug, "the debug tier under impersonation")
	ns := debugOn
	ns.DebugNamespaces = []string{"other"}
	run, _ = debugExecutor(t, ns)
	res = run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil))
	require.False(t, res.OK, "namespace")
	require.Contains(t, res.Error, "DEBUG_NAMESPACES", "namespace")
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
		res := run(c)
		assert.False(t, res.OK, want)
		assert.Contains(t, res.Error, want)
	}
}

func TestDebugSession(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	debugNow = func() time.Time { return t0 }
	t.Cleanup(func() { debugNow = time.Now })
	run, cs := debugExecutor(t, debugOn)
	ctx := context.Background()

	// The dry run changes nothing and says what would happen.
	m := decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), func(p *protocol.CommandPayload) { p.DryRun = true })))
	d := m.Debug
	require.NotNil(t, d, "report")
	assert.Equal(t, "ana@example.com", d.User)
	assert.Equal(t, "oper8-debug-abc123def", d.Container)
	assert.Equal(t, 10, d.Minutes)
	assert.True(t, d.ExpiresAt.Equal(t0.Add(10*time.Minute)), "expiresAt: %v", d.ExpiresAt)
	assert.Contains(t, d.Attach, "kubectl attach -it -n shop web-1 -c oper8-debug-abc123def")
	_, err := cs.RbacV1().Roles("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.Error(t, err, "the dry run granted access")
	p, _ := cs.CoreV1().Pods("shop").Get(ctx, "web-1", metav1.GetOptions{})
	require.Empty(t, p.Spec.EphemeralContainers, "the dry run added a container")

	m = decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)))
	pod, _ := cs.CoreV1().Pods("shop").Get(ctx, "web-1", metav1.GetOptions{})
	require.Len(t, pod.Spec.EphemeralContainers, 1)
	ec := pod.Spec.EphemeralContainers[0]
	sc := ec.SecurityContext
	assert.Equal(t, "busybox:1.37", ec.Image)
	assert.Equal(t, "app", ec.TargetContainerName)
	assert.Equal(t, "timeout -s KILL 600 sh", strings.Join(ec.Command, " "))
	assert.True(t, ec.Stdin)
	assert.True(t, ec.TTY)
	assert.Empty(t, ec.VolumeMounts)
	assert.Empty(t, ec.Env)
	assert.Equal(t, int64(65534), *sc.RunAsUser)
	assert.True(t, *sc.RunAsNonRoot)
	assert.False(t, *sc.Privileged)
	assert.False(t, *sc.AllowPrivilegeEscalation)
	assert.True(t, *sc.ReadOnlyRootFilesystem)
	assert.Len(t, sc.Capabilities.Drop, 1)
	assert.Empty(t, sc.Capabilities.Add)
	role, err := cs.RbacV1().Roles("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.NoError(t, err)
	for _, r := range role.Rules {
		require.Equal(t, []string{"web-1"}, r.ResourceNames, "the role is not limited to the pod: %+v", role.Rules)
		for _, v := range r.Verbs {
			require.True(t, v == "get" || (v == "create" && r.Resources[0] == "pods/attach"), "verb %s on %v", v, r.Resources)
		}
	}
	require.Equal(t, "2026-12-03T10:10:00Z", role.Annotations[protocol.DebugExpiresAnnot], "expiry")
	b, err := cs.RbacV1().RoleBindings("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, b.Subjects, 1)
	require.Equal(t, "User", b.Subjects[0].Kind)
	require.Equal(t, "ana@example.com", b.Subjects[0].Name)
	require.Equal(t, "Role", b.RoleRef.Kind)
	// The same session again: refused.
	res := run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil))
	require.False(t, res.OK, "a session twice")

	// The reaper leaves it until it expires, then deletes it.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reapOnce(ctx, cs, "", log)
	_, err = cs.RbacV1().Roles("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.NoError(t, err, "reaped before expiry")
	debugNow = func() time.Time { return t0.Add(11 * time.Minute) }
	reapOnce(ctx, cs, "", log)
	_, err = cs.RbacV1().Roles("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.Error(t, err, "an expired role kept")
	_, err = cs.RbacV1().RoleBindings("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.Error(t, err, "an expired binding kept")
	// end_debug after expiry: nothing to do, and it says so.
	m = decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, nil)))
	require.True(t, m.Debug.Ended, "end after expiry")
	require.Contains(t, m.Message, "already gone", "end after expiry")
	require.NotEqual(t, "null", string(m.After), "end after expiry")
}

func TestEndDebug(t *testing.T) {
	debugNow = func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { debugNow = time.Now })
	run, cs := debugExecutor(t, debugOn)
	ctx := context.Background()
	decodeMutation(t, run(contract(protocol.ActionDebugPod, "shop", "web-1", debugParams(nil), nil)))
	res := run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def", "user": "x"}, nil))
	require.False(t, res.OK, "end_debug with extra params")
	res = run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, func(p *protocol.CommandPayload) { p.ResourceVersion = "1" }))
	require.False(t, res.OK, "end_debug with a resourceVersion")
	m := decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, func(p *protocol.CommandPayload) { p.DryRun = true })))
	require.Contains(t, m.Message, "would end ana@example.com", "dry run")
	_, err := cs.RbacV1().Roles("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.NoError(t, err, "the dry run ended it")
	m = decodeMutation(t, run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "abc123def"}, nil)))
	require.Contains(t, m.Message, "can no longer attach", "end")
	_, err = cs.RbacV1().RoleBindings("shop").Get(ctx, "oper8-debug-abc123def", metav1.GetOptions{})
	require.Error(t, err, "binding kept")
	// A role with the name that is not the session's is not touched.
	_, _ = cs.RbacV1().Roles("shop").Create(ctx, rbacRole("oper8-debug-zzz999zzz"), metav1.CreateOptions{})
	res = run(contract(protocol.ActionEndDebug, "shop", "web-1", map[string]string{"session": "zzz999zzz"}, nil))
	require.False(t, res.OK, "deleted a role that is not a session's")
}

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

func debugParams(mod func(map[string]string)) map[string]string {
	p := map[string]string{"image": "busybox:1.37", "target": "app", "minutes": "10", "user": "ana@example.com", "session": "abc123def"}
	if mod != nil {
		mod(p)
	}
	return p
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
