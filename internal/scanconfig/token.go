package scanconfig

import (
	"fmt"
	"strings"
)

// issuedToken is a token that a platform or CI system provides, in a file or in
// an environment variable. A source can set only one of the two.
type issuedToken struct {
	File string `yaml:"token_file"`
	Env  string `yaml:"token_env"`
}

// read returns the token. Ilune calls it at every sign-in, because platforms
// replace these tokens regularly. Errors name the file or variable, never the
// token.
func (t issuedToken) read() (string, error) {
	if t.Env != "" {
		token, err := fromEnvironment(t.Env)
		if err != nil {
			return "", err
		}
		token = strings.TrimSpace(token)
		if token == "" {
			return "", fmt.Errorf("environment variable %s holds only spaces", t.Env)
		}
		return token, nil
	}
	return readToken(t.File)
}
