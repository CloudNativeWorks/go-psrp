package psrp_test

import (
	"context"
	"fmt"
	"log"
	"os"

	psrp "github.com/CloudNativeWorks/go-psrp"
	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// Run a command on a JEA endpoint over HTTPS with NTLM.
func Example() {
	ctx := context.Background()
	pool, err := psrp.Open(ctx, psrp.Config{
		Host:              "server.example.com",
		UseTLS:            true,
		Auth:              psrp.AuthNTLM,
		Username:          `EXAMPLE\svc-deploy`,
		Password:          os.Getenv("DEPLOY_PASSWORD"),
		ConfigurationName: "CertDeploy", // the JEA endpoint
	})
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close(ctx)

	pfx, _ := os.ReadFile("site.pfx")
	res, err := pool.PowerShell().
		AddCommand("Install-SiteCertificate").
		AddParameter("Pfx", pfx).
		AddParameter("Password", clixml.SecureString(os.Getenv("PFX_PASSWORD"))).
		Invoke(ctx)
	if err != nil {
		log.Print(err)
		return
	}
	for _, e := range res.Errors {
		log.Printf("error: %v", e)
	}
	for _, out := range res.Output {
		fmt.Println(out)
	}
}

// Kerberos needs the server's DNS name; KDCs are found through DNS unless
// listed. Plain HTTP is encrypted with the Kerberos session key.
func ExampleOpen_kerberos() {
	ctx := context.Background()
	pool, err := psrp.Open(ctx, psrp.Config{
		Host:     "web01.corp.example.com",
		Auth:     psrp.AuthKerberos,
		Username: "svc-deploy@CORP.EXAMPLE.COM",
		Password: os.Getenv("DEPLOY_PASSWORD"),
		Kerberos: psrp.KerberosConfig{KDCs: []string{"dc01.corp.example.com"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close(ctx)
}

// Stream the records of a long command as they arrive.
func ExamplePowerShell_Events() {
	ctx := context.Background()
	var pool *psrp.RunspacePool // opened with psrp.Open
	for ev, err := range pool.PowerShell().AddCommand("Get-ChildItem").AddParameter("Path", `C:\inetpub`).Events(ctx) {
		if err != nil {
			log.Fatal(err)
		}
		switch ev.Stream {
		case psrp.StreamOutput:
			if o, ok := ev.Value.(*clixml.Object); ok {
				fmt.Println(o.String("FullName"))
			}
		case psrp.StreamWarning:
			log.Println("warning:", ev.Value.(*psrp.InformationalRecord).Message)
		}
	}
}
