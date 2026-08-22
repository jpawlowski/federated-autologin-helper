package oidc

import "fmt"

// Preset supplies sensible defaults for one identity provider. Every value stays
// overridable: these are a starting point, not a policy.
//
// The presets exist because the differences between providers are real but narrow, and
// making an operator discover each one by trial is needless. They are not code paths —
// nothing downstream branches on which provider is in use.
type Preset struct {
	Name string

	// GroupsClaim and GroupsShape are where providers diverge most.
	GroupsClaim string
	GroupsShape ClaimShape

	// Notes is shown in the setup documentation and in configuration errors. Each one
	// is a thing that has cost somebody an afternoon.
	Notes []string
}

var presets = map[string]Preset{
	"keycloak": {
		Name:        "Keycloak",
		GroupsClaim: "groups",
		GroupsShape: ShapeStringArray,
		Notes: []string{
			"Groups are not in the token by default: add a Group Membership mapper to a client scope.",
			"With \"Full group path\" enabled the values look like /it/admins, and the role mapping must use exactly that form.",
			"Add an Audience mapper, or the audience is 'account' and the API will reject the token.",
			"Add the extension origins under Web Origins, or the token exchange fails on CORS.",
		},
	},
	"entra": {
		Name:        "Microsoft Entra ID",
		GroupsClaim: "roles",
		GroupsShape: ShapeStringArray,
		Notes: []string{
			"Prefer app roles over groups: the groups claim carries object GUIDs rather than names, and is replaced by a directory pointer above roughly 150 groups.",
			"Set accessTokenAcceptedVersion to 2 in the app manifest, or tokens arrive under the sts.windows.net issuer and validation fails for no visible reason.",
			"Register the extension redirect URIs under the Single-page application platform. Registered as a mobile or desktop client there is no CORS on the token endpoint and the exchange cannot complete.",
			"Bind a Conditional Access policy to an authentication context (c1…c25) and request it through FALH_ADMIN_ACR_VALUES; the result arrives in the acrs claim.",
		},
	},
	"authentik": {
		Name:        "Authentik",
		GroupsClaim: "groups",
		GroupsShape: ShapeStringArray,
		Notes: []string{
			"The issuer lives under /application/o/<slug>/, which is an unusual discovery path and easy to get wrong.",
			"Emit groups through a scope mapping on the provider.",
		},
	},
	"authelia": {
		Name:        "Authelia",
		GroupsClaim: "groups",
		GroupsShape: ShapeStringArray,
		Notes: []string{
			"Request the groups scope, or the claim is absent.",
			"Clients are declared in YAML; public clients require PKCE, which FALH uses anyway.",
		},
	},
	"zitadel": {
		Name:        "Zitadel",
		GroupsClaim: "urn:zitadel:iam:org:project:roles",
		GroupsShape: ShapeObjectKeys,
		Notes: []string{
			"Role names are the object keys, not the values. Reading them as an array finds nothing, which looks like a permissions problem rather than a configuration one.",
			"Access tokens are opaque unless the application is set to issue JWTs; otherwise use introspection.",
			"Add the API application to the same project so the audience is emitted.",
		},
	},
}

// LookupPreset returns the defaults for a named provider.
func LookupPreset(name string) (Preset, error) {
	if name == "" {
		return Preset{}, nil
	}
	p, ok := presets[name]
	if !ok {
		return Preset{}, fmt.Errorf("oidc: unknown preset %q; expected keycloak, entra, authentik, authelia or zitadel", name)
	}
	return p, nil
}

// PresetNames lists the available presets.
func PresetNames() []string {
	return []string{"keycloak", "entra", "authentik", "authelia", "zitadel"}
}
