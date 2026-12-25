package scanconfig

import "net/http"

// AuthMethodBearer sends a long-lived token with each request. It is for
// sources such as GitLab, whose tokens need no sign-in.
const AuthMethodBearer = "bearer"

// TypeBearerToken reads the token from the environment variable named in
// secret_env.
const TypeBearerToken = "bearer_token"

type bearerSettings struct {
	SecretEnv string `yaml:"secret_env"`
}

var bearerTypes = map[string]credentialType{
	TypeBearerToken: {
		authMethod: AuthMethodBearer, parse: parseBearerToken,
		settings: []field{{name: "secret_env", required: true}},
	},
}

func parseBearerToken(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[bearerSettings](c)
	if err != nil {
		return nil, err
	}
	return func(Source, map[string]string, http.RoundTripper) (Signer, error) {
		token, err := fromEnvironment(settings.SecretEnv)
		if err != nil {
			return nil, err
		}
		return bearerToken(func() (string, error) { return token, nil }), nil
	}, nil
}
