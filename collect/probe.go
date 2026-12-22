package collect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spro1/kubepicket/snapshot"
)

// Ports is the whole network surface kubepicket looks at. It is not a port scanner.
var Ports = []int{443, 6443, 8443, 8080, 8001, 10250, 10255, 2379}

// MaxHosts bounds one remote scan.
const MaxHosts = 1024

// prober sends the only traffic that does not go through the Kubernetes client.
// Every request passes Guard (GET only) and is recorded for the report.
type prober struct {
	client *http.Client
	active bool // allow L2: reads of endpoints that return data
	mu     sync.Mutex
	log    []snapshot.Request
}

func newProber(active bool) *prober {
	tr := &http.Transport{
		// The question is "does it answer without credentials", not "is this the right server".
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		DisableKeepAlives:     true,
	}
	return &prober{active: active, client: &http.Client{Transport: Guard{RT: tr}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// get returns the status (0 if there was no HTTP response) and up to 64 KiB of body.
func (p *prober) get(ctx context.Context, level, url string) (int, string) {
	status, body := 0, ""
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil); err == nil {
		// Ask the API server for object metadata only, so a confirmed anonymous read never carries Secret values.
		req.Header.Set("Accept", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json")
		if resp, err := p.client.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			status, body = resp.StatusCode, string(b)
		}
	}
	p.mu.Lock()
	p.log = append(p.log, snapshot.Request{Level: level, Method: "GET", URL: url, Status: status})
	p.mu.Unlock()
	return status, body
}

func (p *prober) open(ctx context.Context, host string, port int) bool {
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "tcp", addr)
	status := 0
	if err == nil {
		conn.Close()
		status = 1
	}
	p.mu.Lock()
	p.log = append(p.log, snapshot.Request{Level: "L1", Method: "CONNECT", URL: "tcp://" + addr, Status: status})
	p.mu.Unlock()
	return err == nil
}

func version(body, field string) string {
	var v map[string]any
	if json.Unmarshal([]byte(body), &v) != nil {
		return ""
	}
	s, _ := v[field].(string)
	return s
}

// host probes one address on the given ports and classifies what answers.
func (p *prober) host(ctx context.Context, host string, ports []int) []snapshot.Endpoint {
	var out []snapshot.Endpoint
	for _, port := range ports {
		if !p.open(ctx, host, port) {
			continue
		}
		hp := net.JoinHostPort(host, fmt.Sprint(port))
		ep := snapshot.Endpoint{Ref: "Endpoint/" + hp, Host: host, Port: port}
		dashboard := func(scheme string) {
			if _, body := p.get(ctx, "L1", scheme+"://"+hp+"/"); strings.Contains(body, "Kubernetes Dashboard") {
				ep.Kind = "dashboard"
			}
		}
		switch port {
		case 443, 6443, 8443:
			if st, body := p.get(ctx, "L1", "https://"+hp+"/version"); st == 200 && version(body, "gitVersion") != "" {
				ep.Kind, ep.Version = "apiserver", version(body, "gitVersion")
				// Anonymous may be bound to anything; one object of the usual suspects is enough to know.
				for _, res := range []string{"namespaces", "pods", "configmaps", "secrets"} {
					if !p.active || ep.Confirmed {
						break
					}
					st, _ := p.get(ctx, "L2", "https://"+hp+"/api/v1/"+res+"?limit=1")
					ep.Confirmed = st == 200
				}
			} else {
				dashboard("https")
			}
		case 8080, 8001: // legacy insecure port, or a kubectl proxy left listening
			if st, body := p.get(ctx, "L1", "http://"+hp+"/version"); st == 200 && version(body, "gitVersion") != "" {
				ep.Kind, ep.Version, ep.Confirmed = "apiserver-insecure", version(body, "gitVersion"), true
			} else {
				dashboard("http")
			}
		case 10250:
			ep.Kind = "kubelet"
			if p.active {
				st, _ := p.get(ctx, "L2", "https://"+hp+"/pods")
				ep.Confirmed = st == 200
			}
		case 10255:
			ep.Kind = "kubelet-readonly"
			if p.active {
				st, _ := p.get(ctx, "L2", "http://"+hp+"/pods")
				ep.Confirmed = st == 200
			}
		case 2379:
			// An etcd that requires client certificates drops this request; one that answers is open.
			// /version is etcd's public path, so no key is read.
			ep.Kind = "etcd"
			for _, scheme := range []string{"https", "http"} {
				if st, body := p.get(ctx, "L1", scheme+"://"+hp+"/version"); st == 200 && version(body, "etcdserver") != "" {
					ep.Kind, ep.Version = "etcd-open", version(body, "etcdserver")
					break
				}
			}
		}
		if ep.Kind != "" {
			out = append(out, ep)
		}
	}
	return out
}

// Expand turns hosts and CIDRs into addresses. There is no default scope.
func Expand(targets []string) ([]string, error) {
	var out []string
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if !strings.Contains(t, "/") {
			out = append(out, t)
			continue
		}
		pfx, err := netip.ParsePrefix(t)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", t, err)
		}
		for a := pfx.Masked().Addr(); pfx.Contains(a); a = a.Next() {
			if out = append(out, a.String()); len(out) > MaxHosts {
				return nil, fmt.Errorf("target %s is larger than %d addresses; split it", t, MaxHosts)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--remote needs a host or CIDR")
	}
	if len(out) > MaxHosts {
		return nil, fmt.Errorf("%d addresses, at most %d per scan", len(out), MaxHosts)
	}
	return out, nil
}

// Remote looks at hosts the way an outsider without credentials would.
func Remote(ctx context.Context, hosts []string, active bool) *snapshot.Snapshot {
	p := newProber(active)
	s := &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, Mode: "remote", Context: strings.Join(hosts, ","),
		CollectedAt: time.Now().UTC(), Collected: map[string]string{"endpoints": snapshot.OK}}
	if len(hosts) > 3 {
		s.Context = fmt.Sprintf("%s +%d", hosts[0], len(hosts)-1)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 32) // also the rate limit: at most 32 hosts in flight
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			eps := p.host(ctx, h, Ports)
			mu.Lock()
			s.Endpoints = append(s.Endpoints, eps...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(s.Endpoints, func(i, j int) bool { return s.Endpoints[i].Ref < s.Endpoints[j].Ref })
	for _, e := range s.Endpoints {
		if e.Kind == "apiserver" && s.ClusterVersion == "" {
			s.ClusterVersion = e.Version
		}
	}
	s.Requests = p.log
	return s
}
