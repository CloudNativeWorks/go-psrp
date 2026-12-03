package psrp_test

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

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

// consoleHost answers Read-Host and confirmation prompts from the
// terminal and prints what the command writes to its host.
type consoleHost struct {
	psrp.HostUIBase // refuses everything not overridden below
}

func (consoleHost) ReadLine(context.Context) (string, error) {
	var s string
	_, err := fmt.Scanln(&s)
	return s, err
}

func (consoleHost) PromptForChoice(_ context.Context, caption, message string, choices []psrp.ChoiceDescription, def int) (int, error) {
	fmt.Println(caption + ": " + message)
	for i, c := range choices {
		fmt.Printf("  [%d] %s\n", i, c.Label)
	}
	n := def
	_, err := fmt.Scanln(&n)
	return n, err
}

func (consoleHost) Write(_ context.Context, w psrp.HostWrite) {
	fmt.Print(w.Text)
	if w.Kind != psrp.HostWriteText {
		fmt.Println()
	}
}

// A host lets commands ask questions (Read-Host, -Confirm) instead of
// failing.
func ExampleHostUI() {
	ctx := context.Background()
	pool, err := psrp.Open(ctx, psrp.Config{
		Host:     "server.example.com",
		UseTLS:   true,
		Username: `EXAMPLE\admin`,
		Password: os.Getenv("ADMIN_PASSWORD"),
		HostUI:   consoleHost{},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close(ctx)
	_, err = pool.PowerShell().AddCommand("Remove-Item").AddParameter("Path", `C:\old`).AddSwitch("Recurse").AddSwitch("Confirm").Invoke(ctx)
	if err != nil {
		log.Print(err)
	}
}

// List what a JEA endpoint lets the account run.
func ExampleRunspacePool_GetCommandMetadata() {
	ctx := context.Background()
	pool, err := psrp.Open(ctx, psrp.Config{
		Host:              "server.example.com",
		UseTLS:            true,
		Username:          `EXAMPLE\svc-deploy`,
		Password:          os.Getenv("DEPLOY_PASSWORD"),
		ConfigurationName: "CertDeploy",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close(ctx)
	cmds, err := pool.GetCommandMetadata(ctx, psrp.CommandQuery{})
	if err != nil {
		log.Print(err)
		return
	}
	for _, c := range cmds {
		fmt.Println(c.CommandType, c.Name)
	}
}

// Start a long command, leave it running on the server and collect its
// output later, possibly from another process.
func ExampleRunspacePool_Disconnect() {
	ctx := context.Background()
	cfg := psrp.Config{Host: "server.example.com", UseTLS: true, Username: `EXAMPLE\admin`, Password: os.Getenv("ADMIN_PASSWORD")}
	pool, err := psrp.Open(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	pl, err := pool.PowerShell().AddCommand("Start-Sleep").AddParameter("Seconds", int32(600)).Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if err := pool.Disconnect(ctx, time.Hour); err != nil {
		log.Fatal(err)
	}
	poolID, pipelineID := pool.ID(), pl.ID()
	_ = pool.Close(ctx) // the pool stays on the server

	// Later:
	again, err := psrp.Connect(ctx, cfg, poolID)
	if err != nil {
		log.Fatal(err)
	}
	defer again.Close(ctx)
	res, err := again.Pipeline(pipelineID).Wait(ctx)
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Println(len(res.Output), "objects")
}
