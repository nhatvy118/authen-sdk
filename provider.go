package authen

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
)

// SignerProvider defines the interface for custom signing implementations
type SignerProvider interface {
	// Sign signs the given payload and returns the signature
	Sign(payload []byte, privKey string) (signature []byte, err error)
}

// defaultSignerProvider is the default implementation using the SDK's built-in JWT signer
type defaultSignerProvider struct{}

// NewDefaultSignerProvider creates a new default signer provider
func NewDefaultSignerProvider() SignerProvider {
	return &defaultSignerProvider{}
}

// Sign signs the payload using the SDK's built-in JWT signer
func (d *defaultSignerProvider) Sign(payload []byte, privKey string) (signature []byte, err error) {
	signer := jwt.NewJWTSigner(privKey)
	signatureStr, err := signer.SignString(string(payload))
	if err != nil {
		return nil, err
	}
	// SignString returns the signature as a string (base64 encoded)
	return []byte(signatureStr), nil
}
