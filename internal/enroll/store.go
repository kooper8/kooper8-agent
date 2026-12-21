package enroll

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	certKey = "tls.crt"
	keyKey  = "tls.key"
)

// SecretStore keeps credentials in one Secret; RBAC grants get/update on that name only.
type SecretStore struct {
	Client    kubernetes.Interface
	Namespace string
	Name      string
}

func (s *SecretStore) Load(ctx context.Context) ([]byte, []byte, error) {
	sec, err := s.Client.CoreV1().Secrets(s.Namespace).Get(ctx, s.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil, ErrNoCredentials
	}
	if err != nil {
		return nil, nil, err
	}
	if len(sec.Data[certKey]) == 0 || len(sec.Data[keyKey]) == 0 {
		return nil, nil, ErrNoCredentials
	}
	return sec.Data[certKey], sec.Data[keyKey], nil
}

func (s *SecretStore) Save(ctx context.Context, certPEM, keyPEM []byte) error {
	secrets := s.Client.CoreV1().Secrets(s.Namespace)
	sec, err := secrets.Get(ctx, s.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: s.Name, Namespace: s.Namespace},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{certKey: certPEM, keyKey: keyPEM},
		}, metav1.CreateOptions{FieldManager: "kooper8"})
		return err
	}
	if err != nil {
		return err
	}
	if sec.Data == nil {
		sec.Data = map[string][]byte{}
	}
	sec.Data[certKey], sec.Data[keyKey] = certPEM, keyPEM
	_, err = secrets.Update(ctx, sec, metav1.UpdateOptions{FieldManager: "kooper8"})
	return err
}

// DirStore keeps credentials in a directory, for local development.
type DirStore struct{ Dir string }

func (d DirStore) Load(context.Context) ([]byte, []byte, error) {
	c, err1 := os.ReadFile(filepath.Join(d.Dir, certKey))
	k, err2 := os.ReadFile(filepath.Join(d.Dir, keyKey))
	if errors.Is(err1, os.ErrNotExist) || errors.Is(err2, os.ErrNotExist) {
		return nil, nil, ErrNoCredentials
	}
	if err := errors.Join(err1, err2); err != nil {
		return nil, nil, err
	}
	return c, k, nil
}

func (d DirStore) Save(_ context.Context, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return err
	}
	// MkdirAll leaves an existing directory's mode alone.
	if err := os.Chmod(d.Dir, 0o700); err != nil {
		return err
	}
	// Key first: a crash in between leaves a mismatched pair, which Init re-enrolls.
	for _, f := range []struct {
		name string
		data []byte
	}{{keyKey, keyPEM}, {certKey, certPEM}} {
		tmp := filepath.Join(d.Dir, "."+f.name+".tmp")
		if err := os.WriteFile(tmp, f.data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(d.Dir, f.name)); err != nil {
			return fmt.Errorf("save %s: %w", f.name, err)
		}
	}
	return nil
}
