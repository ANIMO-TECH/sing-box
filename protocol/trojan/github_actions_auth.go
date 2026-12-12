package trojan

import (
	"crypto/subtle"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trojan"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type githubActionsAuth struct {
	digest       [trojan.KeyLength]byte
	destinations map[M.Socksaddr]struct{}
}

func newGitHubActionsAuth(config *option.TrojanGitHubActionsAuthOptions) (*githubActionsAuth, error) {
	if config == nil {
		return nil, nil
	}
	if config.TokenEnv == "" {
		return nil, E.New("http_auth.github_actions.token_env is required")
	}
	token := os.Getenv(config.TokenEnv)
	if strings.TrimSpace(token) == "" {
		return nil, E.New("http_auth.github_actions.token_env references an empty environment variable")
	}
	if len(config.AllowedDestinations) == 0 {
		return nil, E.New("http_auth.github_actions.allowed_destinations is required")
	}
	destinations := make(map[M.Socksaddr]struct{}, len(config.AllowedDestinations))
	for _, value := range config.AllowedDestinations {
		host, rawPort, err := net.SplitHostPort(value)
		if err != nil {
			return nil, E.New("invalid host:port in http_auth.github_actions.allowed_destinations")
		}
		port, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || port == 0 {
			return nil, E.New("invalid port in http_auth.github_actions.allowed_destinations")
		}
		destination := canonicalGitHubDestination(M.ParseSocksaddrHostPort(host, uint16(port)))
		if !destination.IsIP() && !M.IsDomainName(destination.Fqdn) {
			return nil, E.New("invalid host in http_auth.github_actions.allowed_destinations")
		}
		destinations[destination] = struct{}{}
	}
	return &githubActionsAuth{digest: trojan.Key(token), destinations: destinations}, nil
}

func (a *githubActionsAuth) matches(digest string) bool {
	return a != nil && subtle.ConstantTimeCompare([]byte(digest), a.digest[:]) == 1
}

func (a *githubActionsAuth) allows(destination M.Socksaddr) bool {
	_, permitted := a.destinations[canonicalGitHubDestination(destination)]
	return permitted
}

func canonicalGitHubDestination(destination M.Socksaddr) M.Socksaddr {
	destination.Fqdn = strings.ToLower(strings.TrimSuffix(destination.Fqdn, "."))
	return destination.Unwrap()
}
