package commands

import (
	"fmt"
	"log/slog"

	"github.com/oper8-live/oper8-protocol/protocol"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chartutil"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// helmEnv is everything a Helm action uses, all acting as one person.
type helmEnv struct {
	cfg    *action.Configuration
	dyn    dynamic.Interface
	mapper meta.RESTMapper
	// caps lets charts render without the API server.
	caps func() (*chartutil.KubeVersion, chartutil.VersionSet, error)
}

// HelmFactory builds a Helm environment acting as actor (nil: the agent).
type HelmFactory func(actor *protocol.Actor, namespace string) (*helmEnv, error)

func NewHelmFactory(base *rest.Config, log *slog.Logger) HelmFactory {
	return func(actor *protocol.Actor, namespace string) (*helmEnv, error) {
		cfg := rest.CopyConfig(base)
		if actor != nil {
			cfg.Impersonate = rest.ImpersonationConfig{UserName: actor.User, Groups: actor.Groups}
		}
		getter := newRESTGetter(cfg, namespace)
		ac := new(action.Configuration)
		logf := func(format string, v ...any) { log.Debug("helm: " + fmt.Sprintf(format, v...)) }
		if err := ac.Init(getter, namespace, "secret", logf); err != nil {
			return nil, fmt.Errorf("helm: %w", err)
		}
		dyn, err := dynamic.NewForConfig(cfg)
		if err != nil {
			return nil, err
		}
		mapper, err := getter.ToRESTMapper()
		if err != nil {
			return nil, err
		}
		dc, err := getter.ToDiscoveryClient()
		if err != nil {
			return nil, err
		}
		caps := func() (*chartutil.KubeVersion, chartutil.VersionSet, error) {
			v, err := dc.ServerVersion()
			if err != nil {
				return nil, nil, fmt.Errorf("reading the cluster's version: %w", err)
			}
			vs, err := action.GetVersionSet(dc)
			if err != nil {
				return nil, nil, err
			}
			return &chartutil.KubeVersion{Version: v.GitVersion, Major: v.Major, Minor: v.Minor}, vs, nil
		}
		return &helmEnv{cfg: ac, dyn: dyn, mapper: mapper, caps: caps}, nil
	}
}

// restGetter adapts one rest.Config to Helm, caching discovery per command.
type restGetter struct {
	cfg       *rest.Config
	namespace string
	dc        discovery.CachedDiscoveryInterface
}

var _ genericclioptions.RESTClientGetter = (*restGetter)(nil)

func newRESTGetter(cfg *rest.Config, namespace string) *restGetter {
	return &restGetter{cfg: cfg, namespace: namespace}
}

func (g *restGetter) ToRESTConfig() (*rest.Config, error) { return rest.CopyConfig(g.cfg), nil }

func (g *restGetter) ToDiscoveryClient() (discovery.CachedDiscoveryInterface, error) {
	if g.dc == nil {
		dc, err := discovery.NewDiscoveryClientForConfig(g.cfg)
		if err != nil {
			return nil, err
		}
		g.dc = memory.NewMemCacheClient(dc)
	}
	return g.dc, nil
}

func (g *restGetter) ToRESTMapper() (meta.RESTMapper, error) {
	dc, err := g.ToDiscoveryClient()
	if err != nil {
		return nil, err
	}
	return restmapper.NewShortcutExpander(restmapper.NewDeferredDiscoveryRESTMapper(dc), dc, nil), nil
}

// ToRawKubeConfigLoader only supplies the namespace; there is no kubeconfig in-cluster.
func (g *restGetter) ToRawKubeConfigLoader() clientcmd.ClientConfig {
	return &nsConfig{getter: g}
}

type nsConfig struct{ getter *restGetter }

func (c *nsConfig) RawConfig() (clientcmdapi.Config, error) { return clientcmdapi.Config{}, nil }
func (c *nsConfig) ClientConfig() (*rest.Config, error)     { return c.getter.ToRESTConfig() }
func (c *nsConfig) Namespace() (string, bool, error)        { return c.getter.namespace, true, nil }
func (c *nsConfig) ConfigAccess() clientcmd.ConfigAccess {
	return clientcmd.NewDefaultClientConfigLoadingRules()
}
