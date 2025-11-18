package authen

import (
	"log/slog"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// tokenGenerator is the concrete implementation of TokenGenerator interface
type tokenGenerator struct {
	provider SignerProvider
}

// NewTokenGenerator creates a new instance of TokenGenerator with default provider
func NewTokenGenerator() TokenGenerator {
	return &tokenGenerator{
		provider: NewDefaultSignerProvider(),
	}
}

// NewTokenGeneratorWithProvider creates a new instance of TokenGenerator with custom provider
func NewTokenGeneratorWithProvider(provider SignerProvider) TokenGenerator {
	if provider == nil {
		return NewTokenGenerator()
	}
	return &tokenGenerator{
		provider: provider,
	}
}

// CreateAccessToken creates an access token (VC JWT) from credential content
func (tg *tokenGenerator) CreateAccessToken(presentationContents PresentationContents) string {

	// Create VP JWT
	_, err := vp.NewJWTPresentation(presentationContents.Presentation)
	if err != nil {
		slog.Error("Fail to create VP presentation", "error", err)

		return ""
	}

	// Serialize VP to JWT string
	// signData, err := vpPresentation.GetSigningInput()
	// if err != nil {
	// 	return ""
	// }

	return ""
}
