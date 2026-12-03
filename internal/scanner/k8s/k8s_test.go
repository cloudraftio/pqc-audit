package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	admv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

const notAKey = "this must never be parsed or reported"

func obj(apiVersion, kind, ns, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "spec": spec}}
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func fixtures(t *testing.T) (*kubefake.Clientset, *dynfake.FakeDynamicClient) {
	web := testutil.GenCert(t, "rsa2048", "shop.example.test", time.Now().AddDate(1, 0, 0))
	ca := testutil.GenCert(t, "ecdsa", "cluster-ca", time.Now().AddDate(12, 0, 0))
	hook := testutil.GenCert(t, "ed25519", "hook-ca", time.Now().AddDate(1, 0, 0))

	kube := kubefake.NewSimpleClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-tls"}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": web.CertPEM, "tls.key": []byte(notAKey)},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "opaque"}, Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"tls.crt": hook.CertPEM, "password": []byte(notAKey)},
		},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "kube-root-ca.crt"}, Data: map[string]string{"ca.crt": string(ca.CertPEM), "note": "hello"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "kube-root-ca.crt"}, Data: map[string]string{"ca.crt": string(ca.CertPEM)}},
		&netv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
			Spec:       netv1.IngressSpec{TLS: []netv1.IngressTLS{{Hosts: []string{"shop.example.test"}, SecretName: "web-tls"}}},
		},
		&admv1.ValidatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "policy"},
			Webhooks:   []admv1.ValidatingWebhook{{Name: "check.example.test", ClientConfig: admv1.WebhookClientConfig{CABundle: hook.CertPEM}}},
		},
	)

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrCertificate: "CertificateList", gvrGateway: "GatewayList", gvrAPIService: "APIServiceList", gvrIssuer: "IssuerList", gvrClusterIssuer: "ClusterIssuerList"},
		obj("cert-manager.io/v1", "Certificate", "shop", "web", map[string]any{
			"secretName": "web-tls", "duration": "2160h",
			"privateKey": map[string]any{"algorithm": "RSA", "size": int64(2048)},
		}),
		obj("cert-manager.io/v1", "Certificate", "shop", "defaults", map[string]any{"secretName": "x"}),
		obj("apiregistration.k8s.io/v1", "APIService", "", "v1beta1.metrics.k8s.io", map[string]any{
			"caBundle": base64.StdEncoding.EncodeToString(ca.CertPEM),
		}),
	)
	// Created through the API because the fake's kind-to-resource guesser
	// pluralises "Gateway" incorrectly for objects passed to the constructor.
	gw := obj("gateway.networking.k8s.io/v1", "Gateway", "shop", "gw", map[string]any{
		"listeners": []any{map[string]any{"hostname": "api.example.test", "tls": map[string]any{"certificateRefs": []any{map[string]any{"name": "web-tls"}}}}},
	})
	if _, err := dyn.Resource(gvrGateway).Namespace("shop").Create(context.Background(), gw, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	return kube, dyn
}

func run(t *testing.T, kube *kubefake.Clientset, dyn *dynfake.FakeDynamicClient, ns string) ([]model.Asset, []model.Gap, bool) {
	t.Helper()
	inv, gaps, failed := scanner.Run(context.Background(), []scanner.Scanner{NewWithClients(kube, dyn, ns, "")})
	return inv.Assets(), gaps, failed
}

func paths(a model.Asset) string {
	var p []string
	for _, l := range a.Locations {
		p = append(p, l.Path)
	}
	return strings.Join(p, " ")
}

func TestScanCluster(t *testing.T) {
	kube, dyn := fixtures(t)
	assets, gaps, failed := run(t, kube, dyn, "")
	if failed || len(gaps) != 0 {
		t.Fatalf("failed=%v gaps=%v", failed, gaps)
	}
	var web, ca, hook, cmReq, cmDefault bool
	for _, a := range assets {
		switch {
		case a.Kind == model.KindCertificate && a.Algorithm == "RSA":
			web = true
			l := a.Locations[0]
			if l.Path != "Secret/shop/web-tls#tls.crt" || l.Type != model.LocK8s || l.Detail != "serves api.example.test, shop.example.test" {
				t.Errorf("web cert location: %+v", l)
			}
		case a.Kind == model.KindCertificate && a.Algorithm == "ECDSA":
			ca = true
			p := paths(a)
			for _, want := range []string{"ConfigMap/shop/kube-root-ca.crt#ca.crt", "ConfigMap/other/kube-root-ca.crt#ca.crt", "APIService/v1beta1.metrics.k8s.io#caBundle"} {
				if !strings.Contains(p, want) {
					t.Errorf("CA cert missing location %s in %s", want, p)
				}
			}
		case a.Kind == model.KindCertificate && a.Algorithm == "Ed25519":
			hook = true
			if p := paths(a); p != "ValidatingWebhookConfiguration/policy#check.example.test" {
				t.Errorf("webhook cert locations: %s (opaque secrets must not be read)", p)
			}
		case a.Kind == model.KindKey && a.Context == "cert-manager" && a.Props["duration"] == "2160h":
			cmReq = a.Algorithm == "RSA" && a.KeySize == 2048 && a.Locations[0].Path == "Certificate/shop/web"
		case a.Kind == model.KindKey && a.Context == "cert-manager":
			cmDefault = a.Algorithm == "RSA" && a.KeySize == 2048
		default:
			t.Errorf("unexpected asset: %+v", a)
		}
	}
	if !web || !ca || !hook || !cmReq || !cmDefault {
		t.Errorf("missing assets: web=%v ca=%v hook=%v cert-manager=%v default=%v", web, ca, hook, cmReq, cmDefault)
	}
	js, _ := json.Marshal(assets)
	if strings.Contains(string(js), notAKey) {
		t.Error("secret data leaked into assets")
	}
}

func TestNamespaceScope(t *testing.T) {
	kube, dyn := fixtures(t)
	assets, _, _ := run(t, kube, dyn, "other")
	for _, a := range assets {
		if strings.Contains(paths(a), "/shop/") {
			t.Errorf("asset from another namespace: %s", paths(a))
		}
	}
}

func TestForbiddenAndAbsentAPIs(t *testing.T) {
	kube, dyn := fixtures(t)
	kube.PrependReactor("list", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", nil)
	})
	dyn.PrependReactor("list", "certificates", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "cert-manager.io", Resource: "certificates"}, "")
	})
	assets, gaps, failed := run(t, kube, dyn, "")
	if failed {
		t.Fatal("forbidden resources must not fail the scan")
	}
	if len(gaps) != 1 || !strings.Contains(gaps[0].Message, "secrets") {
		t.Errorf("want one gap about secrets, got %v", gaps)
	}
	var sawCA bool
	for _, a := range assets {
		if a.Kind == model.KindCertificate && a.Algorithm == "ECDSA" {
			sawCA = true
		}
		if a.Context == "cert-manager" || strings.HasPrefix(paths(a), "Secret/") {
			t.Errorf("unexpected asset %s", paths(a))
		}
	}
	if !sawCA {
		t.Error("configmaps were not scanned after the secrets failure")
	}
}
