package commands

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
)

func rollbackPayload(dryRun bool, params map[string]string) protocol.CommandPayload {
	p := payload(protocol.ActionHelmRollback, "web", "shop")
	p.Actor = &protocol.Actor{User: "alice@corp.com"}
	p.DryRun, p.Params = dryRun, params
	return p
}

func TestHelmRollbackLifecycle(t *testing.T) {
	v1 := chartArchive(t, "shop", "1.0.0", map[string]string{"deploy.yaml": deployTpl, "service.yaml": serviceTpl}, nil)
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, v1)

	if res := f.priv(rollbackPayload(true, nil)); res.OK || !strings.Contains(res.Error, "not found") {
		t.Fatalf("rolling back a missing release: %+v", res)
	}
	mutationOf(t, f.priv(installPayload(false, `{"replicaCount":3}`)))
	if res := f.priv(rollbackPayload(true, nil)); res.OK || !strings.Contains(res.Error, "no revision before 1") {
		t.Fatalf("rolling back the first revision: %+v", res)
	}
	up := upgradePayload(false, `{"replicaCount":5}`, map[string]string{protocol.HelmReuseValues: "true"})
	mutationOf(t, f.priv(up))

	// Back to the revision before: the Deployment and Service are updated.
	m := mutationOf(t, f.priv(rollbackPayload(true, nil)))
	h := m.Helm
	if !m.DryRun || h.RollbackTo != 1 || h.PreviousRevision != 2 || h.Revision != 3 || !slices.Equal(h.ValuesChanged, []string{"replicaCount"}) {
		t.Fatalf("dry run: %+v", h)
	}
	if got := changes(h); got["Deployment/shop"] != protocol.HelmChangeUpdate || got["Service/shop"] != protocol.HelmChangeUpdate {
		t.Fatalf("changes: %+v", got)
	}
	if rel, _ := f.cfg.Releases.Last("shop"); rel.Version != 2 {
		t.Fatalf("a dry run stored revision %d", rel.Version)
	}
	if res := f.priv(rollbackPayload(true, map[string]string{protocol.HelmToRevision: "2"})); res.OK || !strings.Contains(res.Error, "already") {
		t.Fatalf("rolling back to the current revision: %+v", res)
	}
	if res := f.priv(rollbackPayload(true, map[string]string{protocol.HelmToRevision: "9"})); res.OK || !strings.Contains(res.Error, "no revision 9") {
		t.Fatalf("rolling back to a missing revision: %+v", res)
	}

	stale := map[string]string{protocol.HelmExpectRevision: "1", protocol.HelmExpectObjects: h.ObjectsDigest}
	if res := f.priv(rollbackPayload(false, stale)); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale revision: %+v", res)
	}
	m = mutationOf(t, f.priv(rollbackPayload(false, map[string]string{protocol.HelmExpectRevision: "2", protocol.HelmExpectObjects: h.ObjectsDigest})))
	if m.DryRun || m.Helm.Revision != 3 || m.Helm.Status != "deployed" {
		t.Fatalf("rollback: %+v", m.Helm)
	}
	rel, err := f.cfg.Releases.Last("shop")
	if err != nil || rel.Version != 3 {
		t.Fatalf("stored release: %+v %v", rel, err)
	}
	if b, _ := json.Marshal(rel.Config); !strings.Contains(string(b), `"replicaCount":3`) {
		t.Fatalf("rolled-back values: %s", b)
	}
}
