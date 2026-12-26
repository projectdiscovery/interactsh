package types

import "time"

// Interaction is an interaction received to the server.
type Interaction struct {
	// Protocol for interaction, can contains HTTP/DNS/SMTP,etc.
	Protocol string `json:"protocol"`
	// UniqueID is the uniqueID for the subdomain receiving the interaction.
	UniqueID string `json:"unique-id"`
	// FullId is the full path for the subdomain receiving the interaction.
	FullId string `json:"full-id"`
	// QType is the question type for the interaction
	QType string `json:"q-type,omitempty"`
	// RawRequest is the raw request received by the interactsh server.
	RawRequest string `json:"raw-request,omitempty"`
	// RawResponse is the raw response sent by the interactsh server.
	RawResponse string `json:"raw-response,omitempty"`
	// SMTPFrom is the mail form field
	SMTPFrom string `json:"smtp-from,omitempty"`
	// SMTPTranscript is the commands the SMTP client sent, without message bodies.
	SMTPTranscript string `json:"smtp-transcript,omitempty"`
	// RemoteAddress is the remote address for interaction
	RemoteAddress string `json:"remote-address"`
	// Timestamp is the timestamp for the interaction
	Timestamp time.Time           `json:"timestamp"`
	AsnInfo   []map[string]string `json:"asninfo,omitempty"`
	// Note is the note the client attached to the payload, never sent by the server.
	Note string `json:"note,omitempty"`
}

// RegisterRequest is a request for client registration to interactsh server.
type RegisterRequest struct {
	// PublicKey is the public RSA Key of the client.
	PublicKey string `json:"public-key"`
	// SecretKey is the secret-key for correlation ID registered for the client.
	SecretKey string `json:"secret-key"`
	// CorrelationID is an ID for correlation with requests.
	CorrelationID string `json:"correlation-id"`
}

// DeregisterRequest is a request for client deregistration to interactsh server.
type DeregisterRequest struct {
	// CorrelationID is an ID for correlation with requests.
	CorrelationID string `json:"correlation-id"`
	// SecretKey is the secretKey for the interactsh client.
	SecretKey string `json:"secret-key"`
}

// PollResponse is the response for a polling request
type PollResponse struct {
	Data    []string `json:"data"`
	Extra   []string `json:"extra"`
	AESKey  string   `json:"aes_key"`
	TLDData []string `json:"tlddata,omitempty"`
}

// Capabilities advertises optional server features to clients at registration.
// Clients use it to decide whether to attempt an upload at all, and which URLs
// are worth printing.
type Capabilities struct {
	Upload            bool  `json:"upload"`
	UploadMaxFileSize int64 `json:"upload-max-file-size,omitempty"`
	UploadMaxFiles    int   `json:"upload-max-files,omitempty"`
	FTP               bool  `json:"ftp"`
}

// RegisterResponse is the response to a client registration. The bare
// {"message": ...} shape older clients expect is preserved, so an old client
// against a new server simply ignores the extra key, and a new client against
// an old server sees a nil Capabilities.
type RegisterResponse struct {
	Message      string        `json:"message"`
	Capabilities *Capabilities `json:"capabilities,omitempty"`
}

// UploadFileRequest is a single file within an upload request.
type UploadFileRequest struct {
	Name string `json:"name"`
	Data string `json:"data"` // base64
}

// UploadRequest is a request to host files against a correlation ID.
type UploadRequest struct {
	CorrelationID string              `json:"correlation-id"`
	SecretKey     string              `json:"secret-key"`
	Files         []UploadFileRequest `json:"files"`
}

// UploadedFileResponse describes one hosted file. Paths rather than URLs: the
// server does not know which of its domains, or which scheme, the client will
// use to reference the file.
type UploadedFileResponse struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	HTTPPath string `json:"http-path"`
	FTPPath  string `json:"ftp-path"`
}

// UploadResponse is the response to a successful upload.
type UploadResponse struct {
	Message string                 `json:"message"`
	Files   []UploadedFileResponse `json:"files"`
}
