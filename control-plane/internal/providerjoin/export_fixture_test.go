package providerjoin

import "github.com/openinfra/network/internal/pki"

// ExportJoinFixtureCA gives the external join tests the test certificate authority of the internal fixtures.
func ExportJoinFixtureCA() *pki.CA { return joinFixtureCA() }
