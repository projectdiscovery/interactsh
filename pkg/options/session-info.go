package options

type SessionInfo struct {
	ServerURL     string `yaml:"server-url"`
	Token         string `yaml:"server-token"`
	PrivateKey    string `yaml:"private-key"`
	CorrelationID string `yaml:"correlation-id"`
	SecretKey     string `yaml:"secret-key"`
	PublicKey     string `yaml:"public-key"`
	// Notes maps payload ids to their notes, so a resumed session still shows
	// the note on interactions with payloads generated before it was saved.
	Notes map[string]string `yaml:"notes,omitempty"`
}
