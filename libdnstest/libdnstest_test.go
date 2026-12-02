// Package libdnstest runs the libdns provider test suite against this
// provider. It is a separate module so that the main module does not
// depend on the pre-release libdns version that ships libdnstest.
//
// By default the suite runs against an in-memory fake of the Edge DNS API.
// To run it against a real zone, set AKAMAI_TEST_ZONE (with a trailing dot)
// and EdgeGrid credentials in AKAMAI_HOST, AKAMAI_CLIENT_TOKEN,
// AKAMAI_CLIENT_SECRET and AKAMAI_ACCESS_TOKEN. The suite creates and
// deletes records whose names start with "test-" in that zone.
package libdnstest

import (
	"os"
	"testing"

	"github.com/glennpratt/libdns-akamai"
	"github.com/glennpratt/libdns-akamai/internal/fakeedgedns"
	"github.com/libdns/libdns/libdnstest"
)

func TestFakeEdgeDNS(t *testing.T) {
	srv := fakeedgedns.New("example.com", "example.org")
	defer srv.Close()
	p := &akamai.Provider{
		Host:         srv.Host(),
		ClientToken:  "akab-client-token",
		ClientSecret: "client-secret",
		AccessToken:  "akab-access-token",
		HTTPClient:   srv.Client(),
	}
	suite := libdnstest.NewTestSuite(p, "example.com.")
	suite.ExpectEmptyZone = true
	suite.RunTests(t)
}

func TestLiveEdgeDNS(t *testing.T) {
	zone := os.Getenv("AKAMAI_TEST_ZONE")
	if zone == "" {
		t.Skip("AKAMAI_TEST_ZONE not set")
	}
	p := &akamai.Provider{EdgercPath: os.Getenv("AKAMAI_EDGERC"), EdgercSection: os.Getenv("AKAMAI_EDGERC_SECTION")}
	suite := libdnstest.NewTestSuite(p, zone)
	suite.ExpectEmptyZone = true
	suite.RunTests(t)
}
