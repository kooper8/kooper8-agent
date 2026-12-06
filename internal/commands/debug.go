package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// debugUID and debugGID: the debug container runs as nobody.
const debugUID = 65534

// debugNow is the agent's clock for sessions (tests replace it).
var debugNow = time.Now

// debugPod adds the session's ephemeral container to the pod and grants
// the user attach on that pod alone, until the session expires. It runs
// only as a change plan: a dry run first, then with the plan.
func debugPod(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if err := protocol.CheckDebugParams(p.Action, p.Params); err != nil {
		return "", err
	}
	if p.Plan == "" {
		return "", errors.New("debug_pod runs only as a change plan")
	}
	image := p.Params[protocol.DebugImage]
	if !slices.Contains(e.Policy.DebugImages, image) {
		return "", fmt.Errorf("image %q is not in DEBUG_IMAGES (%v)", image, e.Policy.DebugImages)
	}
	minutes, _ := protocol.DebugMinutesOf(p.Params)
	if e.Policy.DebugMaxMinutes > 0 && minutes > e.Policy.DebugMaxMinutes {
		return "", fmt.Errorf("minutes must be at most %d on this cluster (DEBUG_MAX_MINUTES)", e.Policy.DebugMaxMinutes)
	}
	session, user, target := p.Params[protocol.DebugSession], p.Params[protocol.DebugUser], p.Params[protocol.DebugTarget]
	name := protocol.DebugName(session)

	pod, err := c.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	if p.ResourceVersion != "" && pod.ResourceVersion != p.ResourceVersion {
		return "", mutation{kind: "Pod"}.stale(p, pod.ResourceVersion)
	}
	if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
		return "", fmt.Errorf("pod %s is %s, not running", p.Name, pod.Status.Phase)
	}
	if pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC {
		// A shell in the host's namespaces is a shell on the node.
		return "", errors.New("the pod uses the host's network, PID or IPC namespace: no debug container")
	}
	if target != "" && !slices.ContainsFunc(pod.Spec.Containers, func(c corev1.Container) bool { return c.Name == target }) {
		return "", fmt.Errorf("pod %s has no container %q", p.Name, target)
	}
	if slices.ContainsFunc(pod.Spec.EphemeralContainers, func(c corev1.EphemeralContainer) bool { return c.Name == name }) {
		return "", fmt.Errorf("session %s already has a container in this pod", session)
	}

	expires := debugNow().UTC().Add(time.Duration(minutes) * time.Minute).Truncate(time.Second)
	var dryRun []string
	if p.DryRun {
		dryRun = []string{metav1.DryRunAll}
	}
	updated := pod.DeepCopy()
	updated.Spec.EphemeralContainers = append(updated.Spec.EphemeralContainers, debugContainer(name, image, target, minutes))
	after, err := c.CoreV1().Pods(p.Namespace).UpdateEphemeralContainers(ctx, p.Name, updated, metav1.UpdateOptions{FieldManager: fieldManager, DryRun: dryRun})
	if err != nil {
		if apierrors.IsConflict(err) && p.ResourceVersion != "" {
			return "", mutation{kind: "Pod"}.stale(p, "")
		}
		return "", fmt.Errorf("adding the debug container: %w", err)
	}

	meta := metav1.ObjectMeta{
		Name: name, Namespace: p.Namespace,
		Labels: map[string]string{"app.kubernetes.io/managed-by": "oper8", protocol.DebugSessionLabel: session},
		Annotations: map[string]string{
			protocol.DebugExpiresAnnot: expires.Format(time.RFC3339), protocol.DebugUserAnnot: user,
			protocol.DebugPodAnnot: p.Name, protocol.DebugContainerAnnot: name, protocol.DebugPlanAnnot: p.Plan,
		},
	}
	role := &rbacv1.Role{ObjectMeta: meta, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, ResourceNames: []string{p.Name}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"pods/attach"}, ResourceNames: []string{p.Name}, Verbs: []string{"create", "get"}},
	}}
	binding := &rbacv1.RoleBinding{ObjectMeta: *meta.DeepCopy(),
		Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: user}},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
	}
	create := metav1.CreateOptions{FieldManager: fieldManager, DryRun: dryRun}
	if _, err := c.RbacV1().Roles(p.Namespace).Create(ctx, role, create); err != nil {
		return "", fmt.Errorf("granting attach: %w", err)
	}
	if p.DryRun {
		// A dry-run Role is not stored, and the API server must find the
		// Role to check a binding to it: ask whether the binding would be
		// allowed instead.
		if err := canCreateBindings(ctx, c, p.Namespace); err != nil {
			return "", fmt.Errorf("granting attach: %w", err)
		}
	} else if _, err := c.RbacV1().RoleBindings(p.Namespace).Create(ctx, binding, create); err != nil {
		_ = c.RbacV1().Roles(p.Namespace).Delete(ctx, name, metav1.DeleteOptions{})
		return "", fmt.Errorf("granting attach: %w", err)
	}

	rep := &protocol.DebugReport{
		Session: session, Container: name, Image: image, Target: target, User: user, Minutes: minutes, ExpiresAt: expires,
		Attach: fmt.Sprintf("kubectl attach -it -n %s %s -c %s", p.Namespace, p.Name, name),
	}
	msg := fmt.Sprintf("%s can attach to %s/%s (container %s, %s) until %s", user, p.Namespace, p.Name, name, image, expires.Format(time.RFC3339))
	if p.DryRun {
		msg = fmt.Sprintf("would let %s attach to %s/%s for %d minutes (container %s, %s)", user, p.Namespace, p.Name, minutes, name, image)
	}
	return debugResult(p, pod, after, msg, rep)
}

// canCreateBindings asks the API server whether the agent may create
// RoleBindings in ns.
func canCreateBindings(ctx context.Context, c kubernetes.Interface, ns string) error {
	r, err := c.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
			Namespace: ns, Verb: "create", Group: rbacv1.GroupName, Resource: "rolebindings",
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	if !r.Status.Allowed {
		return fmt.Errorf("the agent may not create rolebindings in %s", ns)
	}
	return nil
}

// debugContainer: non-root, no capabilities or privilege escalation, a
// read-only root, no volumes or environment; its shell is killed when
// the session ends, so it cannot outlive the grant.
func debugContainer(name, image, target string, minutes int) corev1.EphemeralContainer {
	no, yes, uid := false, true, int64(debugUID)
	return corev1.EphemeralContainer{
		TargetContainerName: target,
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name: name, Image: image, ImagePullPolicy: corev1.PullIfNotPresent,
			Command: []string{"timeout", "-s", "KILL", strconv.Itoa(minutes * 60), "sh"},
			Stdin:   true, TTY: true,
			SecurityContext: &corev1.SecurityContext{
				RunAsUser: &uid, RunAsGroup: &uid, RunAsNonRoot: &yes,
				Privileged: &no, AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes,
				Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
		},
	}
}

// endDebug deletes a session's grant. The ephemeral container cannot be
// removed from the pod (Kubernetes keeps it); its shell ends with the
// session, and without the grant nobody it was for can attach.
func endDebug(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if err := protocol.CheckDebugParams(p.Action, p.Params); err != nil {
		return "", err
	}
	if p.ResourceVersion != "" {
		return "", errors.New("end_debug takes no resourceVersion")
	}
	session := p.Params[protocol.DebugSession]
	name := protocol.DebugName(session)
	pod, err := c.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		pod = nil
	} else if err != nil {
		return "", err
	}
	rep := &protocol.DebugReport{Session: session, Container: name, Ended: true}
	role, err := c.RbacV1().Roles(p.Namespace).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		role = nil
	case err != nil:
		return "", err
	case role.Labels[protocol.DebugSessionLabel] != session || role.Annotations[protocol.DebugPodAnnot] != p.Name:
		return "", fmt.Errorf("role %s is not this session's grant", name)
	}
	if role != nil {
		rep.User = role.Annotations[protocol.DebugUserAnnot]
		rep.ExpiresAt, _ = time.Parse(time.RFC3339, role.Annotations[protocol.DebugExpiresAnnot])
	}
	var dryRun []string
	if p.DryRun {
		dryRun = []string{metav1.DryRunAll}
	}
	if err := deleteGrant(ctx, c, p.Namespace, name, session, dryRun); err != nil {
		return "", err
	}
	msg := "the session's grant was already gone (expired or ended)"
	if role != nil {
		msg = fmt.Sprintf("ended: %s can no longer attach to %s/%s", rep.User, p.Namespace, p.Name)
		if p.DryRun {
			msg = fmt.Sprintf("would end %s's access to %s/%s", rep.User, p.Namespace, p.Name)
		}
	}
	return debugResult(p, pod, pod, msg, rep)
}

// deleteGrant deletes a session's RoleBinding and Role, if they are its.
func deleteGrant(ctx context.Context, c kubernetes.Interface, ns, name, session string, dryRun []string) error {
	if b, err := c.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
		if b.Labels[protocol.DebugSessionLabel] != session {
			return fmt.Errorf("rolebinding %s is not this session's grant", name)
		}
		uid := b.UID
		err := c.RbacV1().RoleBindings(ns).Delete(ctx, name, metav1.DeleteOptions{DryRun: dryRun, Preconditions: &metav1.Preconditions{UID: &uid}})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	if r, err := c.RbacV1().Roles(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
		if r.Labels[protocol.DebugSessionLabel] != session {
			return fmt.Errorf("role %s is not this session's grant", name)
		}
		uid := r.UID
		err := c.RbacV1().Roles(ns).Delete(ctx, name, metav1.DeleteOptions{DryRun: dryRun, Preconditions: &metav1.Preconditions{UID: &uid}})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func debugResult(p *protocol.CommandPayload, before, after *corev1.Pod, msg string, rep *protocol.DebugReport) (string, error) {
	res := protocol.MutationResult{Kind: "Pod", DryRun: p.DryRun, Message: msg, Debug: rep}
	var err error
	// A pod that is gone (ending a session after it) is named, not null:
	// null would read as the change deleting it.
	sum := func(o *corev1.Pod) (json.RawMessage, error) {
		if o == nil {
			return json.Marshal(map[string]string{"namespace": p.Namespace, "name": p.Name})
		}
		return summarize("Pod", o)
	}
	if res.Before, err = sum(before); err != nil {
		return "", err
	}
	if res.After, err = sum(after); err != nil {
		return "", err
	}
	out, err := json.Marshal(res)
	return string(out), err
}

// ReapDebugGrants deletes expired debug grants every interval until ctx
// ends: the agent enforces the expiry itself, whether or not the control
// plane is reachable. It lists in namespaces (all when empty).
func ReapDebugGrants(ctx context.Context, c kubernetes.Interface, namespaces []string, interval time.Duration, log *slog.Logger) {
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for _, ns := range namespaces {
			reapOnce(ctx, c, ns, log)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func reapOnce(ctx context.Context, c kubernetes.Interface, ns string, log *slog.Logger) {
	sel := metav1.ListOptions{LabelSelector: "app.kubernetes.io/managed-by=oper8," + protocol.DebugSessionLabel}
	roles, err := c.RbacV1().Roles(ns).List(ctx, sel)
	if err != nil {
		log.Warn("listing debug grants", "namespace", ns, "err", err)
		return
	}
	bindings, err := c.RbacV1().RoleBindings(ns).List(ctx, sel)
	if err != nil {
		log.Warn("listing debug grants", "namespace", ns, "err", err)
		return
	}
	type grant struct{ ns, name, session, expires string }
	var grants []grant
	for _, r := range roles.Items {
		grants = append(grants, grant{r.Namespace, r.Name, r.Labels[protocol.DebugSessionLabel], r.Annotations[protocol.DebugExpiresAnnot]})
	}
	for _, b := range bindings.Items { // a binding left without its role
		grants = append(grants, grant{b.Namespace, b.Name, b.Labels[protocol.DebugSessionLabel], b.Annotations[protocol.DebugExpiresAnnot]})
	}
	done := map[string]bool{}
	for _, g := range grants {
		if done[g.ns+"/"+g.name] {
			continue
		}
		exp, err := time.Parse(time.RFC3339, g.expires)
		// An unreadable expiry is treated as expired: fail closed.
		if err == nil && debugNow().Before(exp) {
			continue
		}
		done[g.ns+"/"+g.name] = true
		if err := deleteGrant(ctx, c, g.ns, g.name, g.session, nil); err != nil {
			log.Warn("deleting an expired debug grant", "namespace", g.ns, "name", g.name, "err", err)
			continue
		}
		log.Info("debug grant expired and deleted", "namespace", g.ns, "name", g.name, "session", g.session)
	}
}
