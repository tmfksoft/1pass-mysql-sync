package main

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

var k8sNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// newKubeClient uses the standard resolution order: $KUBECONFIG or
// ~/.kube/config if present, otherwise in-cluster service account credentials.
func newKubeClient() (kubernetes.Interface, error) {
	restConfig, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("loading Kubernetes config: %w", err)
	}
	return kubernetes.NewForConfig(restConfig)
}

// loadStaticSecretData collects SECRET_* variables (prefix stripped) from an
// os.Environ()-style list.
func loadStaticSecretData(environ []string) map[string]string {
	data := map[string]string{}
	for _, kv := range environ {
		key, value, ok := strings.Cut(kv, "=")
		if !ok || value == "" {
			continue
		}
		if name, found := strings.CutPrefix(key, "SECRET_"); found && name != "" {
			data[name] = value
		}
	}
	return data
}

// secretNameFor turns a MySQL username into a valid Kubernetes object name:
// MySQL allows uppercase and underscores, Kubernetes names do not.
func secretNameFor(username string) string {
	return "mysql-" + strings.ReplaceAll(strings.ToLower(username), "_", "-")
}

func syncKubernetesSecret(ctx context.Context, client kubernetes.Interface, user syncedUser, defaultNamespace string, staticData map[string]string) error {
	namespace := user.Namespace
	if namespace == "" {
		namespace = defaultNamespace
	}
	name := secretNameFor(user.Username)

	if !k8sNamePattern.MatchString(name) || len(name) > 253 {
		return fmt.Errorf("invalid secret name %q", name)
	}
	if !k8sNamePattern.MatchString(namespace) || len(namespace) > 63 {
		return fmt.Errorf("invalid namespace %q", namespace)
	}

	stringData := make(map[string]string, len(staticData)+3)
	for k, v := range staticData {
		stringData[k] = v
	}
	stringData["MYSQL_USERNAME"] = user.Username
	stringData["MYSQL_PASSWORD"] = user.Password
	stringData["MYSQL_DATABASE"] = user.Database

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "1pass-mysql-sync"},
			Annotations: map[string]string{
				"1pass-mysql-sync/item-id":    user.ItemID,
				"1pass-mysql-sync/item-title": user.ItemTitle,
			},
		},
		Type:       corev1.SecretTypeOpaque,
		StringData: stringData,
	}

	secrets := client.CoreV1().Secrets(namespace)
	existing, err := secrets.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if _, err := secrets.Create(ctx, secret, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("creating secret: %w", err)
		}
		slog.Info("Created Kubernetes secret", "secretName", name, "namespace", namespace)
		return nil
	case err != nil:
		return fmt.Errorf("reading secret: %w", err)
	}

	// Full replace, as before: data not written by this job is dropped.
	secret.ResourceVersion = existing.ResourceVersion
	if _, err := secrets.Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("updating secret: %w", err)
	}
	slog.Info("Updated Kubernetes secret", "secretName", name, "namespace", namespace)
	return nil
}
