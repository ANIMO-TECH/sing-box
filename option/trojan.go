package option

import "github.com/sagernet/sing/common/json/badoption"

type TrojanInboundOptions struct {
	ListenOptions
	HTTPAuth *TrojanHTTPAuthOptions `json:"http_auth,omitempty"`
	Users    []TrojanUser           `json:"users,omitempty"`
	InboundTLSOptionsContainer
	Fallback        *ServerOptions            `json:"fallback,omitempty"`
	FallbackForALPN map[string]*ServerOptions `json:"fallback_for_alpn,omitempty"`
	Multiplex       *InboundMultiplexOptions  `json:"multiplex,omitempty"`
	Transport       *V2RayTransportOptions    `json:"transport,omitempty"`
}

type TrojanUser struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

type TrojanOutboundOptions struct {
	DialerOptions
	ServerOptions
	Password string      `json:"password"`
	Network  NetworkList `json:"network,omitempty"`
	OutboundTLSOptionsContainer
	Multiplex *OutboundMultiplexOptions `json:"multiplex,omitempty"`
	Transport *V2RayTransportOptions    `json:"transport,omitempty"`
}

// TrojanHTTPAuthOptions selects external authentication instead of static users.
type TrojanHTTPAuthOptions struct {
	URL           string                          `json:"url"`
	ServiceToken  string                          `json:"service_token"`
	Timeout       badoption.Duration              `json:"timeout,omitempty"`
	GitHubActions *TrojanGitHubActionsAuthOptions `json:"github_actions,omitempty"`
}

type TrojanGitHubActionsAuthOptions struct {
	TokenEnv            string                     `json:"token_env"`
	AllowedDestinations badoption.Listable[string] `json:"allowed_destinations"`
}
