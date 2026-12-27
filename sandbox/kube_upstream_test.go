package sandbox

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKubeProxyPodGetsUpstreamProxyEnv(t *testing.T) {
	b := &KubernetesBackend{cfg: KubeConfig{
		EgressUpstreamProxy:      "http://203.0.113.10:3128",
		EgressUpstreamProxies:    "socks5://203.0.113.11:1080",
		EgressUpstreamProxyCIDRs: []string{"203.0.113.0/24"},
	}}
	kt := &kubeTask{taskID: "t1", hash: "h"}
	obj, err := b.proxyPodObj("p", kt, []string{"example.com"}, []string{"198.51.100.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := obj["spec"].(map[string]any)
	container := spec["containers"].([]any)[0].(map[string]any)
	env := map[string]string{}
	for _, e := range container["env"].([]any) {
		m := e.(map[string]any)
		env[m["name"].(string)], _ = m["value"].(string)
	}
	if env[EnvEgressUpstreamProxy] != "http://203.0.113.10:3128" ||
		env[EnvEgressUpstreamProxies] != "socks5://203.0.113.11:1080" {
		t.Fatalf("upstream env missing: %v", env)
	}
	if !strings.Contains(env["ARTEX_SCOPE_CIDRS"], EgressNeedsUpstream) {
		t.Fatalf("scope CIDRs lack %s: %q", EgressNeedsUpstream, env["ARTEX_SCOPE_CIDRS"])
	}
	pol := b.proxyPolicyObj("p", kt, []string{"198.51.100.0/24"})
	raw := pol["spec"].(map[string]any)["egress"]
	blob, _ := json.Marshal(raw)
	if !strings.Contains(string(blob), `"cidr":"203.0.113.0/24"`) {
		t.Fatalf("policy lacks upstream CIDR: %s", blob)
	}
}
