package trojan

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/authenticator"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestGitHubActionsAuthenticationKeepsHTTPFallback(t *testing.T) {
	t.Setenv("TEST_GITHUB_PROXY_TOKEN", "synthetic-actions-token")
	githubAuth, err := newGitHubActionsAuth(&option.TrojanGitHubActionsAuthOptions{
		TokenEnv:            "TEST_GITHUB_PROXY_TOKEN",
		AllowedDestinations: []string{"service.example.internal:80"},
	})
	if err != nil {
		t.Fatal(err)
	}

	employeeKey := trojan.Key("synthetic-employee-token")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if request["digest"] == string(employeeKey[:]) {
			io.WriteString(w, "{\"code\":0,\"result\":{\"valid\":true,\"email\":\"employee@example.com\"}}")
		} else {
			io.WriteString(w, "{\"code\":0,\"result\":{\"valid\":false}}")
		}
	}))
	defer server.Close()
	external, err := authenticator.NewHTTP(server.URL, "synthetic-service-token", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer external.Close()

	inbound := &Inbound{githubActionsAuth: githubAuth, externalAuth: external}
	githubKey := trojan.Key("synthetic-actions-token")
	identity, err := inbound.authenticate(context.Background(), string(githubKey[:]), M.Socksaddr{})
	if err != nil || identity.name != "github-actions" || !identity.githubActions || requests.Load() != 0 {
		t.Fatal("expected dedicated GitHub identity without an HTTP authentication request")
	}

	identity, err = inbound.authenticate(context.Background(), string(employeeKey[:]), M.Socksaddr{})
	if err != nil || identity.name != "employee@example.com" || identity.githubActions || requests.Load() != 1 {
		t.Fatal("expected employee credentials to use existing HTTP authentication")
	}

	badKey := trojan.Key("synthetic-invalid-token")
	if _, err = inbound.authenticate(context.Background(), string(badKey[:]), M.Socksaddr{}); err == nil {
		t.Fatal("expected an unknown password to be denied")
	}
}

func TestGitHubActionsOnlyRoutesAllowedTCPDestinations(t *testing.T) {
	t.Setenv("TEST_GITHUB_PROXY_TOKEN", "synthetic-actions-token")
	githubAuth, err := newGitHubActionsAuth(&option.TrojanGitHubActionsAuthOptions{
		TokenEnv:            "TEST_GITHUB_PROXY_TOKEN",
		AllowedDestinations: []string{"service.example.internal:80"},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := &recordingGitHubRouter{}
	inbound := &Inbound{
		githubActionsAuth: githubAuth,
		router:            router,
		logger:            log.NewNOPFactory().Logger(),
	}
	ctx := auth.ContextWithUser(context.Background(), authenticatedUser{index: -1, name: "github-actions", githubActions: true})
	for _, destination := range []string{
		"unexpected.example.internal:80",
		"service.example.internal:443",
		"127.0.0.1:80",
		"SERVICE.example.internal.:80",
	} {
		conn, peer := net.Pipe()
		inbound.newConnection(ctx, conn, adapter.InboundContext{Destination: M.ParseSocksaddr(destination)}, nil)
		peer.Close()
	}
	conn, peer := net.Pipe()
	inbound.newPacketConnection(ctx, &trojan.PacketConn{Conn: conn}, adapter.InboundContext{
		Destination: M.ParseSocksaddr("service.example.internal:80"),
	}, nil)
	peer.Close()
	if router.tcpCalls != 1 || router.udpCalls != 0 || router.user != "github-actions" {
		t.Fatal("expected only the approved TCP destination to reach routing")
	}
}

func TestGitHubActionsRejectsMissingTokenOrInvalidDestination(t *testing.T) {
	t.Setenv("TEST_GITHUB_PROXY_TOKEN", "")
	config := option.TrojanGitHubActionsAuthOptions{
		TokenEnv:            "TEST_GITHUB_PROXY_TOKEN",
		AllowedDestinations: []string{"service.example.internal:80"},
	}
	if _, err := newGitHubActionsAuth(&config); err == nil {
		t.Fatal("expected an empty token to fail validation")
	}

	t.Setenv("TEST_GITHUB_PROXY_TOKEN", "synthetic-actions-token")
	for _, target := range []string{"*.example.internal:80", "service.example.internal", "service.example.internal:0"} {
		config.AllowedDestinations = []string{target}
		if _, err := newGitHubActionsAuth(&config); err == nil {
			t.Errorf("expected invalid destination %q to fail validation", target)
		}
	}
}

type recordingGitHubRouter struct {
	adapter.ConnectionRouterEx
	tcpCalls int
	udpCalls int
	user     string
}

func (r *recordingGitHubRouter) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.tcpCalls++
	r.user = metadata.User
	conn.Close()
}

func (r *recordingGitHubRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.udpCalls++
	conn.Close()
}
