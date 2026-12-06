package psrp

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// TestLiveJEAGroupManagedServiceAccount runs against a JEA endpoint whose
// session configuration sets GroupManagedServiceAccount instead of
// RunAsVirtualAccount (testdata/jea/README.md). A virtual account goes to the
// network as the computer account; a gMSA goes as itself, which is what lets a
// JEA command reach a file share or another server.
//
//	GOPSRP_JEA_GMSA_ENDPOINT     the endpoint running as the gMSA (role GoPsrpGmsa)
//	GOPSRP_JEA_GMSA_ACCOUNT      the account it runs as, e.g. CNW\gopsrp-gmsa$
//	GOPSRP_JEA_GMSA_SHARE        a file on another server only the gMSA may read
//	GOPSRP_JEA_GMSA_VA_ENDPOINT  optional: the same role as a virtual account,
//	                             which must be refused that file
func TestLiveJEAGroupManagedServiceAccount(t *testing.T) {
	base := liveConfig(t)
	endpoint := os.Getenv("GOPSRP_JEA_GMSA_ENDPOINT")
	account := os.Getenv("GOPSRP_JEA_GMSA_ACCOUNT")
	share := os.Getenv("GOPSRP_JEA_GMSA_SHARE")
	if endpoint == "" || account == "" || share == "" {
		t.Skip("GOPSRP_JEA_GMSA_ENDPOINT/GOPSRP_JEA_GMSA_ACCOUNT/GOPSRP_JEA_GMSA_SHARE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	open := func(t *testing.T, name string) *RunspacePool {
		t.Helper()
		cfg := base
		cfg.ConfigurationName = name
		pool, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close(context.Background()) })
		return pool
	}
	readShare := func(pool *RunspacePool) (string, error) {
		res, err := pool.PowerShell().AddCommand("Read-GoPsrpShare").AddParameter("Path", share).Invoke(ctx)
		if err != nil {
			return "", err
		}
		if len(res.Output) != 1 {
			return "", errors.New("no output")
		}
		s, _ := res.Output[0].(string)
		return s, nil
	}

	t.Run("gmsa", func(t *testing.T) {
		pool := open(t, endpoint)
		res, err := pool.PowerShell().AddCommand("Get-GoPsrpWho").Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		o := res.Output[0].(*clixml.Object)
		t.Logf("user %q language %q", o.String("User"), o.String("Language"))
		if !strings.EqualFold(o.String("User"), account) {
			t.Fatalf("runs as %q, want %q", o.String("User"), account)
		}

		text, err := readShare(pool)
		if err != nil {
			t.Fatalf("the gMSA could not read %s: %v", share, err)
		}
		if strings.TrimSpace(text) == "" {
			t.Fatalf("%s is empty", share)
		}
		t.Logf("read %s: %q", share, text)

		// A second pipeline on the same pool keeps the identity.
		if _, err := readShare(pool); err != nil {
			t.Fatalf("second read: %v", err)
		}
	})

	t.Run("virtual-account-refused", func(t *testing.T) {
		va := os.Getenv("GOPSRP_JEA_GMSA_VA_ENDPOINT")
		if va == "" {
			t.Skip("GOPSRP_JEA_GMSA_VA_ENDPOINT not set")
		}
		pool := open(t, va)
		res, err := pool.PowerShell().AddCommand("Get-GoPsrpWho").Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if who := res.Output[0].(*clixml.Object).String("User"); !strings.Contains(who, "WinRM VA") {
			t.Fatalf("not a virtual account: %q", who)
		}
		_, err = readShare(pool)
		var pe *PipelineError
		if !errors.As(err, &pe) {
			t.Fatalf("the virtual account read %s: %v", share, err)
		}
		t.Logf("refused: %s | %s", pe.Record.FullyQualifiedErrorID, pe.Record.Message)
		if !strings.Contains(strings.ToLower(pe.Record.Message), "denied") {
			t.Fatalf("not an access refusal: %s", pe.Record.Message)
		}
	})
}
