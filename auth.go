package authen

// AuthSDK is the main SDK struct
type AuthSDK struct {
	TokenValidator TokenValidator
	TokenGenerator TokenGenerator
}

// NewAuthSDK creates a new instance of AuthSDK
func NewAuthSDK(didUrl string) *AuthSDK {
	return &AuthSDK{
		TokenValidator: NewTokenValidator(didUrl),
		TokenGenerator: NewTokenGenerator(),
	}
}
