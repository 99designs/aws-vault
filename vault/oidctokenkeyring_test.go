package vault

import (
	"testing"

	"github.com/99designs/keyring"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
)

func TestOIDCTokenKeyringHasStoredToken(t *testing.T) {
	const startURL = "https://example.awsapps.com/start"
	tokens := &OIDCTokenKeyring{Keyring: keyring.NewArrayKeyring(nil)}
	if err := tokens.Set(startURL, &ssooidc.CreateTokenOutput{ExpiresIn: 3600}); err != nil {
		t.Fatal(err)
	}

	found, err := tokens.Has(startURL)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("Has(%q) = false after storing an OIDC token", startURL)
	}

	found, err = tokens.Has("https://other.awsapps.com/start")
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("Has reported a token for a start URL that was never stored")
	}
}
