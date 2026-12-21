// Command terraform-provider-openinfra is the OpenInfra Terraform provider
// (ADR-062 Stage E, alpha). It is a tenant-side program: it signs with the
// tenant's own wallet and talks to the chain and the mailboxes the tenant
// names, never to a Control Plane.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/openinfra/network/terraform/provider-openinfra/internal/provider"
)

// version is set at release time; the provider never sends it anywhere.
const version = "0.1.0-dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with debugger support")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/openinfra/openinfra",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
