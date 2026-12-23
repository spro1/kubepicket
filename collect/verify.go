package collect

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	authv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/spro1/kubepicket/snapshot"
)

// question turns a grant read from RBAC objects into what to ask the API server's authorizer:
// may this subject do the grant's first verb on its first resource?
func question(g snapshot.Grant) authv1.SubjectAccessReviewSpec {
	q := authv1.SubjectAccessReviewSpec{}
	switch kind, name, _ := strings.Cut(g.Subject, "/"); kind {
	case "ServiceAccount":
		ns, sa, _ := strings.Cut(name, "/")
		q.User = "system:serviceaccount:" + ns + ":" + sa
		q.Groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}
	case "Group":
		q.User, q.Groups = "kubepicket-verify", []string{name}
	default:
		q.User, q.Groups = name, []string{"system:authenticated"}
	}
	first := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return l[0]
	}
	if len(g.Resources) == 0 {
		q.NonResourceAttributes = &authv1.NonResourceAttributes{Path: first(g.NonResourceURLs), Verb: first(g.Verbs)}
		return q
	}
	res, sub, _ := strings.Cut(g.Resources[0], "/")
	q.ResourceAttributes = &authv1.ResourceAttributes{Namespace: g.Namespace, Verb: first(g.Verbs), Group: first(g.APIGroups),
		Resource: res, Subresource: sub, Name: first(g.ResourceNames)}
	return q
}

// Verify asks the API server whether each grant really holds and returns those it denies, keyed by
// subject and binding. It sends SubjectAccessReview requests: POSTs that are answered and never stored.
// It confirms that RBAC was read correctly, not that the technique built on the permission works.
func Verify(ctx context.Context, kubeconfig, kctx string, grants []snapshot.Grant) (denied map[string]string, err error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: kctx}).ClientConfig()
	if err != nil {
		return nil, err
	}
	cfg.QPS, cfg.Burst = 50, 100 // one small request per rule; the client default of 5 a second takes half a minute
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { return Guard{RT: rt, AccessReview: true} })
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	denied = map[string]string{}
	for _, g := range grants {
		q := question(g)
		r, err := cs.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authv1.SubjectAccessReview{Spec: q}, metav1.CreateOptions{})
		if err != nil {
			return nil, fmt.Errorf("verify (needs create on subjectaccessreviews): %w", err)
		}
		if !r.Status.Allowed {
			what := q.NonResourceAttributes.String()
			if a := q.ResourceAttributes; a != nil {
				what = strings.TrimSpace(a.Verb + " " + a.Resource + " " + a.Namespace)
			}
			denied[g.Subject+"|"+g.Binding] = what
		}
	}
	return denied, nil
}
