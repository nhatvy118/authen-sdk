package authen

// TokenValidator defines the interface for token validation and parsing
type TokenValidator interface {
	Validate(accessToken string) error
	ParseWithClaims(tokenString string) []VcClaims
}

// TokenGenerator defines the interface for token generation
type TokenGenerator interface {
	CreateAccessToken(presentationContents PresentationContents) string
}
