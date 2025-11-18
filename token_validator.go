package authen

import (
	"encoding/json"
	"log/slog"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// tokenValidator is the concrete implementation of TokenValidator interface
type tokenValidator struct{}

// NewTokenValidator creates a new instance of TokenValidator
func NewTokenValidator(didUrl string) TokenValidator {
	vp.Init(didUrl)
	vc.Init(didUrl)
	return &tokenValidator{}
}

// Validate validates the VP JWT access token
func (tv *tokenValidator) Validate(accessToken string) error {
	// Parse VP JWT with proof verification and VC validation
	_, err := vp.ParseJWTPresentation(accessToken, vp.WithVerifyProof(), vp.WithVCValidation())
	if err != nil {
		slog.Error("Fail to validate token", "error", err)

		return err
	}

	return nil
}

// ParseWithClaims parses the VP JWT token and returns the list of VC claims in the customClaim struct
func (tv *tokenValidator) ParseWithClaims(tokenString string) []VcClaims {
	// Parse VP JWT
	vpPresentation, err := vp.ParseJWTPresentation(tokenString, nil)
	if err != nil {
		slog.Error("Error parsing VP JWT:", "error", err)

		return nil
	}

	// Get VP contents
	vpContentsBytes, err := vpPresentation.GetContents()
	if err != nil {
		slog.Error("Error getting VP contents:", "error", err)

		return nil
	}

	// Parse VP contents as JSON
	var vpData map[string]interface{}
	if err := json.Unmarshal(vpContentsBytes, &vpData); err != nil {
		slog.Error("Error unmarshaling VP contents:", "error", err)

		return nil
	}

	// Extract verifiableCredential array
	vcsRaw, ok := vpData["verifiableCredential"]
	if !ok {
		slog.Error("No verifiableCredential found in VP")

		return nil
	}

	vcsArray, ok := vcsRaw.([]interface{})
	if !ok {
		slog.Error("verifiableCredential is not an array")

		return nil
	}

	// Parse each VC and extract CredentialContents
	var vcClaimsList []VcClaims
	for i, vcItem := range vcsArray {
		var credential vc.Credential
		var err error

		credential, err = vc.ParseCredential([]byte(vcItem.(string)))

		if err != nil {
			slog.Error("Error parsing credential at index %d: %v", "index", i, "error", err)
			continue
		}

		// Get credential contents
		credContentsBytes, err := credential.GetContents()
		if err != nil {
			slog.Error("Error getting credential contents at index %d: %v", "index", i, "error", err)
			continue
		}

		// Parse credential contents to VC Claims
		var vcClaims VcClaims
		if err := json.Unmarshal(credContentsBytes, &vcClaims); err != nil {
			slog.Error("Error unmarshaling credential contents at index %d: %v", "index", i, "error", err)
			continue
		}

		vcClaimsList = append(vcClaimsList, vcClaims)
	}

	return vcClaimsList
}
