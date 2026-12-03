// Package k8s inventories certificates and certificate requests held in a
// Kubernetes cluster. It only issues get/list requests and never parses
// private key data.
package k8s

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	"github.com/cloudraftio/pqc-audit/internal/scanner/tlsprobe"
)

const sourceName = "k8s"

var (
	gvrCertificate   = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	gvrGateway       = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
	gvrAPIService    = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	gvrIssuer        = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "issuers"}
	gvrClusterIssuer = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}

	// ClusterIssuerNamespace is where cert-manager looks for ClusterIssuer
	// secrets (its --cluster-resource-namespace, "cert-manager" by default).
	ClusterIssuerNamespace = "cert-manager"
)

// Options selects the cluster to scan.
type Options struct {
	Kubeconfig string
	Context    string
	Namespace  string // empty means all namespaces
}

type k8sScanner struct {
	kube      kubernetes.Interface
	dyn       dynamic.Interface
	namespace string
	apiServer string // host:port to probe, empty to skip
	name      string
}

// New builds a scanner from a kubeconfig (or in-cluster configuration when
// no kubeconfig is given and the process runs in a pod).
func New(o Options) (scanner.Scanner, error) {
	var cfg *rest.Config
	var err error
	if o.Kubeconfig == "" && o.Context == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		cfg, err = rest.InClusterConfig()
	} else {
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		rules.ExplicitPath = o.Kubeconfig
		cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.Context}).ClientConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("kubernetes configuration: %w", err)
	}
	cfg.UserAgent = "pqcaudit"
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	api := ""
	if u, err := url.Parse(cfg.Host); err == nil && u.Host != "" {
		api = tlsprobe.NormalizeAddr(u.Host)
	}
	s := NewWithClients(kube, dyn, o.Namespace, api).(*k8sScanner)
	s.name = "k8s:" + cfg.Host
	return s, nil
}

// NewWithClients builds a scanner from existing clients (used by tests).
func NewWithClients(kube kubernetes.Interface, dyn dynamic.Interface, namespace, apiServerAddr string) scanner.Scanner {
	return &k8sScanner{kube: kube, dyn: dyn, namespace: namespace, apiServer: apiServerAddr, name: "k8s"}
}

func (s *k8sScanner) Name() string { return s.name }

func loc(kind, ns, name, key string) model.Location {
	p := kind + "/"
	if ns != "" {
		p += ns + "/"
	}
	p += name
	if key != "" {
		p += "#" + key
	}
	return model.Location{Type: model.LocK8s, Path: p}
}

// certsOnly parses PEM data and keeps certificates, so a private key stored
// under an unexpected field is never described or reported.
func certsOnly(data []byte, l model.Location) []model.Asset {
	if !detect.HasPEM(data) {
		return nil
	}
	var out []model.Asset
	for _, a := range detect.ParsePEM(data, l, sourceName, "x509") {
		if a.Kind == model.KindCertificate {
			out = append(out, a)
		}
	}
	return out
}

// listErr classifies a list failure: fatal errors stop the scan, forbidden
// ones become gaps, and absent optional APIs are ignored.
func (s *k8sScanner) listErr(what string, err error, optional bool, gap func(model.Gap)) error {
	switch {
	case err == nil:
		return nil
	case apierrors.IsUnauthorized(err):
		return fmt.Errorf("cluster rejected the credentials while listing %s (expired token or wrong context?): %w", what, err)
	case apierrors.IsForbidden(err):
		gap(model.Gap{Target: s.name, Message: fmt.Sprintf("no permission to list %s; they were not scanned", what)})
		return nil
	case optional && (apierrors.IsNotFound(err) || meta.IsNoMatchError(err)):
		return nil
	default:
		if _, ok := err.(apierrors.APIStatus); ok {
			gap(model.Gap{Target: s.name, Message: fmt.Sprintf("could not list %s: %v", what, err)})
			return nil
		}
		return fmt.Errorf("list %s: %w", what, err)
	}
}

func (s *k8sScanner) Scan(ctx context.Context, emit func(model.Asset), gap func(model.Gap)) error {
	ns := s.namespace
	opts := metav1.ListOptions{}

	// Which hostnames is each TLS secret serving?
	hosts := map[string][]string{}
	ings, err := s.kube.NetworkingV1().Ingresses(ns).List(ctx, opts)
	if err := s.listErr("ingresses", err, false, gap); err != nil {
		return err
	}
	if ings != nil {
		for _, ing := range ings.Items {
			for _, t := range ing.Spec.TLS {
				if t.SecretName != "" {
					key := ing.Namespace + "/" + t.SecretName
					hosts[key] = append(hosts[key], t.Hosts...)
				}
			}
		}
	}
	if gws, err := s.dyn.Resource(gvrGateway).Namespace(ns).List(ctx, opts); s.listErr("gateways", err, true, gap) == nil && err == nil {
		for _, gw := range gws.Items {
			listeners, _, _ := unstructured.NestedSlice(gw.Object, "spec", "listeners")
			for _, l := range listeners {
				lm, ok := l.(map[string]any)
				if !ok {
					continue
				}
				hostname, _, _ := unstructured.NestedString(lm, "hostname")
				refs, _, _ := unstructured.NestedSlice(lm, "tls", "certificateRefs")
				for _, r := range refs {
					if rm, ok := r.(map[string]any); ok {
						name, _ := rm["name"].(string)
						refNS, _ := rm["namespace"].(string)
						if refNS == "" {
							refNS = gw.GetNamespace()
						}
						if name != "" && hostname != "" {
							hosts[refNS+"/"+name] = append(hosts[refNS+"/"+name], hostname)
						}
					}
				}
			}
		}
	}

	// Which cert-manager issuers sign with each CA secret?
	issuedBy := map[string][]string{}
	if iss, err := s.dyn.Resource(gvrIssuer).Namespace(ns).List(ctx, opts); s.listErr("cert-manager issuers", err, true, gap) == nil && err == nil {
		for _, it := range iss.Items {
			if sec, _, _ := unstructured.NestedString(it.Object, "spec", "ca", "secretName"); sec != "" {
				key := it.GetNamespace() + "/" + sec
				issuedBy[key] = append(issuedBy[key], "Issuer "+it.GetName())
			}
		}
	}
	if iss, err := s.dyn.Resource(gvrClusterIssuer).List(ctx, opts); s.listErr("cert-manager clusterissuers", err, true, gap) == nil && err == nil {
		for _, it := range iss.Items {
			if sec, _, _ := unstructured.NestedString(it.Object, "spec", "ca", "secretName"); sec != "" {
				key := ClusterIssuerNamespace + "/" + sec
				issuedBy[key] = append(issuedBy[key], "ClusterIssuer "+it.GetName())
			}
		}
	}

	secrets, err := s.kube.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{FieldSelector: "type=" + string(corev1.SecretTypeTLS)})
	if err := s.listErr("secrets", err, false, gap); err != nil {
		return err
	}
	if secrets != nil {
		for _, sec := range secrets.Items {
			if sec.Type != corev1.SecretTypeTLS {
				continue
			}
			var notes []string
			if h := hosts[sec.Namespace+"/"+sec.Name]; len(h) > 0 {
				sort.Strings(h)
				notes = append(notes, "serves "+strings.Join(dedupe(h), ", "))
			}
			if is := issuedBy[sec.Namespace+"/"+sec.Name]; len(is) > 0 {
				sort.Strings(is)
				notes = append(notes, "CA for cert-manager "+strings.Join(is, ", "))
			}
			detail := strings.Join(notes, "; ")
			// tls.key is deliberately never read.
			for _, key := range []string{corev1.TLSCertKey, "ca.crt"} {
				l := loc("Secret", sec.Namespace, sec.Name, key)
				l.Detail = detail
				for _, a := range certsOnly(sec.Data[key], l) {
					emit(a)
				}
			}
		}
	}

	cms, err := s.kube.CoreV1().ConfigMaps(ns).List(ctx, opts)
	if err := s.listErr("configmaps", err, false, gap); err != nil {
		return err
	}
	if cms != nil {
		for _, cm := range cms.Items {
			for key, val := range cm.Data {
				for _, a := range certsOnly([]byte(val), loc("ConfigMap", cm.Namespace, cm.Name, key)) {
					emit(a)
				}
			}
		}
	}

	if vw, err := s.kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, opts); s.listErr("validatingwebhookconfigurations", err, false, gap) == nil && err == nil {
		for _, cfg := range vw.Items {
			for _, w := range cfg.Webhooks {
				for _, a := range certsOnly(w.ClientConfig.CABundle, loc("ValidatingWebhookConfiguration", "", cfg.Name, w.Name)) {
					emit(a)
				}
			}
		}
	}
	if mw, err := s.kube.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, opts); s.listErr("mutatingwebhookconfigurations", err, false, gap) == nil && err == nil {
		for _, cfg := range mw.Items {
			for _, w := range cfg.Webhooks {
				for _, a := range certsOnly(w.ClientConfig.CABundle, loc("MutatingWebhookConfiguration", "", cfg.Name, w.Name)) {
					emit(a)
				}
			}
		}
	}
	if as, err := s.dyn.Resource(gvrAPIService).List(ctx, opts); s.listErr("apiservices", err, true, gap) == nil && err == nil {
		for _, item := range as.Items {
			b64, _, _ := unstructured.NestedString(item.Object, "spec", "caBundle")
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				for _, a := range certsOnly(raw, loc("APIService", "", item.GetName(), "caBundle")) {
					emit(a)
				}
			}
		}
	}

	if certs, err := s.dyn.Resource(gvrCertificate).Namespace(ns).List(ctx, opts); s.listErr("cert-manager certificates", err, true, gap) == nil && err == nil {
		for _, c := range certs.Items {
			emit(certManagerAsset(c))
		}
	}

	if s.apiServer != "" {
		assets, err := tlsprobe.Probe(ctx, s.apiServer)
		if err != nil {
			gap(model.Gap{Target: s.name, Message: "API server TLS probe failed: " + err.Error()})
		}
		for _, a := range assets {
			for i := range a.Locations {
				if a.Locations[i].Detail == "" {
					a.Locations[i].Detail = "kube-apiserver"
				} else {
					a.Locations[i].Detail = "kube-apiserver " + a.Locations[i].Detail
				}
			}
			emit(a)
		}
	}
	return nil
}

func dedupe(in []string) []string {
	var out []string
	for i, v := range in {
		if i == 0 || v != in[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// certManagerAsset describes the key a cert-manager Certificate requests.
func certManagerAsset(c unstructured.Unstructured) model.Asset {
	alg, _, _ := unstructured.NestedString(c.Object, "spec", "privateKey", "algorithm")
	size, _, _ := unstructured.NestedInt64(c.Object, "spec", "privateKey", "size")
	duration, _, _ := unstructured.NestedString(c.Object, "spec", "duration")
	secret, _, _ := unstructured.NestedString(c.Object, "spec", "secretName")
	if alg == "" {
		alg = "RSA" // cert-manager default
	}
	if size == 0 {
		switch alg {
		case "RSA":
			size = 2048
		case "ECDSA":
			size = 256
		}
	}
	props := map[string]string{}
	if duration != "" {
		props["duration"] = duration
	}
	if secret != "" {
		props["secret"] = secret
	}
	label := alg
	if size > 0 {
		label = fmt.Sprintf("%s-%d", alg, size)
	}
	return model.Asset{
		Kind: model.KindKey, Name: "cert-manager Certificate requesting " + label,
		Algorithm: alg, KeySize: int(size), Usage: model.UsageSignature,
		Confidence: model.ConfidenceMedium, Source: sourceName, Context: "cert-manager",
		Props:     props,
		Locations: []model.Location{loc("Certificate", c.GetNamespace(), c.GetName(), "")},
	}
}
