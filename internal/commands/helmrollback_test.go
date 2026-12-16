package commands

import (
	"encoding/json"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHelmRollbackLifecycle(t *testing.T) {
	v1 := chartArchive(t, "shop", "1.0.0", map[string]string{"deploy.yaml": deployTpl, "service.yaml": serviceTpl}, nil)
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, v1)

	res := f.priv(rollbackPayload(true, nil))
	require.False(t, res.OK, "rolling back a missing release")
	require.Contains(t, res.Error, "not found", "rolling back a missing release")
	mutationOf(t, f.priv(installPayload(false, `{"replicaCount":3}`)))
	res = f.priv(rollbackPayload(true, nil))
	require.False(t, res.OK, "rolling back the first revision")
	require.Contains(t, res.Error, "no revision before 1", "rolling back the first revision")
	up := upgradePayload(false, `{"replicaCount":5}`, map[string]string{protocol.HelmReuseValues: "true"})
	mutationOf(t, f.priv(up))

	// Back to the revision before: the Deployment and Service are updated.
	m := mutationOf(t, f.priv(rollbackPayload(true, nil)))
	h := m.Helm
	assert.True(t, m.DryRun, "dry run")
	assert.Equal(t, 1, h.RollbackTo)
	assert.Equal(t, 2, h.PreviousRevision)
	assert.Equal(t, 3, h.Revision)
	assert.Equal(t, []string{"replicaCount"}, h.ValuesChanged)
	got := changes(h)
	assert.Equal(t, protocol.HelmChangeUpdate, got["Deployment/shop"])
	assert.Equal(t, protocol.HelmChangeUpdate, got["Service/shop"])
	rel, _ := f.cfg.Releases.Last("shop")
	require.Equal(t, 2, rel.Version, "a dry run stored a revision")
	res = f.priv(rollbackPayload(true, map[string]string{protocol.HelmToRevision: "2"}))
	require.False(t, res.OK, "rolling back to the current revision")
	require.Contains(t, res.Error, "already", "rolling back to the current revision")
	res = f.priv(rollbackPayload(true, map[string]string{protocol.HelmToRevision: "9"}))
	require.False(t, res.OK, "rolling back to a missing revision")
	require.Contains(t, res.Error, "no revision 9", "rolling back to a missing revision")

	stale := map[string]string{protocol.HelmExpectRevision: "1", protocol.HelmExpectObjects: h.ObjectsDigest}
	res = f.priv(rollbackPayload(false, stale))
	require.False(t, res.OK, "stale revision")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "stale revision")
	m = mutationOf(t, f.priv(rollbackPayload(false, map[string]string{protocol.HelmExpectRevision: "2", protocol.HelmExpectObjects: h.ObjectsDigest})))
	assert.False(t, m.DryRun, "rollback")
	assert.Equal(t, 3, m.Helm.Revision)
	assert.Equal(t, "deployed", m.Helm.Status)
	rel, err := f.cfg.Releases.Last("shop")
	require.NoError(t, err)
	require.Equal(t, 3, rel.Version)
	b, _ := json.Marshal(rel.Config)
	require.Contains(t, string(b), `"replicaCount":3`, "rolled-back values")
}

func rollbackPayload(dryRun bool, params map[string]string) protocol.CommandPayload {
	p := payload(protocol.ActionHelmRollback, "web", "shop")
	p.Actor = &protocol.Actor{User: "alice@corp.com"}
	p.DryRun, p.Params = dryRun, params
	return p
}
