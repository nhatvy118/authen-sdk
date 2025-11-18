package authen

// tokenGenerator is the concrete implementation of TokenGenerator interface
type tokenGenerator struct {
}

// NewTokenGenerator creates a new instance of TokenGenerator
func NewTokenGenerator() TokenGenerator {
	return &tokenGenerator{}
}

// CreateAccessToken creates an access token (VC JWT) from credential content
func (tg *tokenGenerator) CreateAccessToken(credentialContent CredentialContent) string {
	// Create VC from credential content
	// vcCredential, err := vc.NewJWTCredential(credentialContent.Credential)
	// if err != nil {
	// 	return ""
	// }

	// // Create VP contents with the VC
	// vpContents := vp.PresentationContents{
	// 	Context: []interface{}{
	// 		"https://www.w3.org/2018/credentials/v1",
	// 	},
	// 	Types: []string{
	// 		"VerifiablePresentation",
	// 	},
	// 	Holder:                string(issuerAddress),
	// 	VerifiableCredentials: []vc.Credential{vcCredential},
	// }

	// // Create VP JWT
	// vpPresentation, err := vp.NewJWTPresentation(vpContents)
	// if err != nil {
	// 	return ""
	// }

	// // Serialize VP to JWT string
	// serialized, err := vpPresentation.Serialize()
	// if err != nil {
	// 	return ""
	// }

	// jwtString, ok := serialized.(string)
	// if !ok {
	// 	return ""
	// }

	return ""
}
