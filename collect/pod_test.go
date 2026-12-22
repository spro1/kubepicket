package collect

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestCapabilities(t *testing.T) {
	status := func(bnd string) string { return "Name:\tsleep\nCapEff:\t0000000000000000\nCapBnd:\t" + bnd + "\n" }
	for _, c := range []struct {
		bnd        string
		privileged bool
		added      []string
	}{
		{"00000000a80425fb", false, nil},                   // container runtime default
		{"000001ffffffffff", true, nil},                    // privileged, cap_last_cap=40
		{"00000000a82425fb", false, []string{"SYS_ADMIN"}}, // default + SYS_ADMIN
		{"00000000a80435fb", false, []string{"NET_ADMIN"}},
	} {
		p, a := capabilities(status(c.bnd), 40)
		if p != c.privileged || !reflect.DeepEqual(a, c.added) {
			t.Errorf("%s: privileged=%v added=%v, want %v %v", c.bnd, p, a, c.privileged, c.added)
		}
	}
}

func TestHostMounts(t *testing.T) {
	mountinfo := `2338 2168 0:214 / / rw,relatime - overlay overlay rw,lowerdir=/x
2339 2338 0:216 / /proc rw - proc proc rw
2345 2338 259:1 / /host rw,relatime - ext4 /dev/vda1 rw
2351 2345 0:5 / /host/proc rw - proc proc rw
2352 2345 259:2 /lib/modules /host/usr/lib/modules ro - xfs /dev/vdb rw
2353 2345 0:4 net:[4026533682] /host/run/netns/cni-1 rw - nsfs nsfs rw
2346 2338 259:1 /var/log /hostlog rw,relatime - ext4 /dev/vda1 rw
2354 2338 0:300 / /kindroot rw - overlay overlay rw,lowerdir=/y
2347 2338 259:1 /var/lib/kubelet/pods/8f1/etc-hosts /etc/hosts rw - ext4 /dev/vda1 rw
2348 2338 259:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/ab/resolv.conf /etc/resolv.conf rw - ext4 /dev/vda1 rw
2349 2338 0:26 /containerd/containerd.sock /run/containerd.sock rw - tmpfs tmpfs rw
2350 2338 0:200 / /var/run/secrets/kubernetes.io/serviceaccount ro - tmpfs tmpfs rw`
	// The host root appears once, without the mounts it drags along; a node whose own root is an
	// overlay (kind) is still seen; kubelet and runtime plumbing is not.
	want := []string{"/", "/var/log", "/", "/containerd/containerd.sock"}
	if got := hostMounts(mountinfo); !reflect.DeepEqual(got, want) {
		t.Errorf("hostMounts = %v, want %v", got, want)
	}
}

func TestGatewayAndToken(t *testing.T) {
	route := "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0101F40A\t0003\neth0\t0001F40A\t00000000\t0001\n"
	if got := gateway(route); got != "10.244.1.1" {
		t.Errorf("gateway = %q", got)
	}
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"system:serviceaccount:shop:web"}`))
	if got := jwtServiceAccount("h." + claims + ".sig"); got != "shop/web" {
		t.Errorf("service account = %q", got)
	}
}

func TestExpand(t *testing.T) {
	got, err := Expand([]string{"10.0.0.0/30", "api.example.test"})
	if err != nil || len(got) != 5 || got[0] != "10.0.0.0" || got[4] != "api.example.test" {
		t.Errorf("Expand = %v, %v", got, err)
	}
	if _, err := Expand([]string{"10.0.0.0/16"}); err == nil {
		t.Error("a /16 must be refused")
	}
	if _, err := Expand(nil); err == nil {
		t.Error("no default scope: empty targets must be refused")
	}
}

// A fake kubelet that serves /pods to anyone: reachable without --active, confirmed with it,
// and the audit log holds exactly what was sent, all of it GET.
func TestProbeKubeletPassiveVsActive(t *testing.T) {
	hits := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != "GET" {
			t.Errorf("probe sent %s", r.Method)
		}
		fmt.Fprint(w, `{"items":[]}`)
	}))
	l, err := net.Listen("tcp", "127.0.0.1:10250")
	if err != nil {
		t.Skip("port 10250 is in use:", err)
	}
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()

	for _, active := range []bool{false, true} {
		hits = 0
		p := newProber(active)
		eps := p.host(context.Background(), "127.0.0.1", []int{10250})
		if len(eps) != 1 || eps[0].Kind != "kubelet" || eps[0].Confirmed != active {
			t.Fatalf("active=%v: %+v", active, eps)
		}
		l2 := 0
		for _, r := range p.log {
			if r.Level == "L2" {
				l2++
			}
		}
		if want := map[bool]int{false: 0, true: 1}[active]; hits != want || l2 != want {
			t.Errorf("active=%v: server saw %d requests, log has %d L2, want %d (log %v)", active, hits, l2, want, p.log)
		}
	}
}
