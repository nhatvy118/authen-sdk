package authen

// AuthSDK is the main SDK struct
type AuthSDK struct {
	TokenValidator TokenValidator
	TokenGenerator TokenGenerator
}

// NewAuthSDK creates a new instance of AuthSDK with default token generator
func NewAuthSDK(didUrl string) *AuthSDK {
	return &AuthSDK{
		TokenValidator: NewTokenValidator(didUrl),
		TokenGenerator: NewTokenGenerator(),
	}
}

// NewAuthSDKWithProvider creates a new instance of AuthSDK with custom signer provider
func NewAuthSDKWithProvider(didUrl string, provider SignerProvider) *AuthSDK {
	return &AuthSDK{
		TokenValidator: NewTokenValidator(didUrl),
		TokenGenerator: NewTokenGeneratorWithProvider(provider),
	}
}
