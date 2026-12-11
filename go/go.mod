module github.com/ye4241/omc-qwenwork-oauth

go 1.27

require (
	github.com/router-for-me/CLIProxyAPI/v8 v8.0.67
	gopkg.in/yaml.v3 v3.0.1
)

// SDK v8.0.67's replace directive does not propagate to consumers.
replace github.com/MoeForge/moego v0.1.0-alpha.1 => github.com/router-for-me/moego v0.1.2
