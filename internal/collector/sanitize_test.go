package collector

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The point of this test: secrets that commonly hide in pod specs must not
// appear anywhere in what we ship to the backend.
func TestSanitizePodStripsSecrets(t *testing.T) {
	const secret = "s3cr3t-hunter2"
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "api-0", Namespace: "prod",
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"env":[{"name":"DB_PASSWORD","value":"` + secret + `"}]}`,
				"vault.hashicorp.com/agent-inject-token":           secret,
			},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:    "api",
			Image:   "corp/api:1.2.3",
			Command: []string{"/app", "--db-password=" + secret},
			Args:    []string{"--token", secret},
			Env:     []corev1.EnvVar{{Name: "DB_PASSWORD", Value: secret}},
		}}},
	}
	out, err := json.Marshal(SanitizePod(pod))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("secret leaked into sanitized output: %s", out)
	}
	if !strings.Contains(string(out), "corp/api:1.2.3") {
		t.Fatal("expected image to be kept")
	}
}

func TestImageLocal(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for in, want := range map[string]bool{
		"docker://" + d: true, d: true,
		"docker-pullable://nginx@" + d: false, "docker.io/library/nginx@" + d: false, "": false,
	} {
		if got := imageLocal(in); got != want {
			t.Errorf("imageLocal(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestImageDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"docker.io/library/nginx@" + d: d, d: d, "docker-pullable://nginx@" + d: d,
		"": "", "nginx:1.25": "", "sha256:short": "", "sha256:" + strings.Repeat("zz", 32): "",
	} {
		if got := imageDigest(in); got != want {
			t.Errorf("imageDigest(%q) = %q, want %q", in, got, want)
		}
	}
}

// The informer's transform must keep imageID: without it no container has
// a digest and image scans can only be matched by workload.
func TestPrunedPodKeepsImageDigest(t *testing.T) {
	const d = "sha256:e013d0d5e4e25d00c61a7ff839927a1f36479678f11e49502b53a5e0b14f10c3"
	p := fullPod()
	p.Status.ContainerStatuses[0].ImageID = "docker-pullable://registry.k8s.io/etcd@" + d
	got := SanitizePod(prunePod(p))
	for _, c := range got.Containers {
		if c.Name == "api" && c.ImageDigest != d {
			t.Fatalf("digest after pruning: %q", c.ImageDigest)
		}
	}
}
