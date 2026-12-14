package commands

import (
	"bytes"

	"helm.sh/helm/v3/pkg/release"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// scopeCheck re-applies checkHelmScope to the manifest Helm actually
// installs. The preflight render runs without the API server, so a chart's
// `lookup` calls can render different objects at install time.
// Helm 3 does not post-render hooks: those rely on the preflight check and
// the person's RBAC.
type scopeCheck struct {
	env       *helmEnv
	policy    Policy
	namespace string
	crdKinds  map[schema.GroupKind]bool
}

func (s scopeCheck) Run(rendered *bytes.Buffer) (*bytes.Buffer, error) {
	objs, err := releaseObjects(s.env, &release.Release{Manifest: rendered.String()}, s.crdKinds, s.namespace)
	if err != nil {
		return nil, err
	}
	if err := checkHelmScope(objs, nil, s.policy, s.namespace); err != nil {
		return nil, err
	}
	return rendered, nil
}
