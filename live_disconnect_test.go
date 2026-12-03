package psrp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestLiveDisconnect(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	t.Run("same-client", func(t *testing.T) {
		pool, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close(ctx)
		pl, err := pool.PowerShell().AddScript(`1..6 | ForEach-Object { $_; Start-Sleep -Milliseconds 700 }`).Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Read the first record, then disconnect while the reader waits.
		got := []any{}
		readErr := make(chan error, 1)
		go func() {
			for ev, err := range pl.Events(ctx) {
				if err != nil {
					readErr <- err
					return
				}
				if ev.Stream != StreamOutput {
					continue // e.g. "Preparing modules for first use" progress
				}
				got = append(got, ev.Value)
				if len(got) == 1 {
					go func() {
						if err := pool.Disconnect(ctx, 0); err != nil {
							t.Error(err)
						}
					}()
				}
			}
			readErr <- nil
		}()
		if err := <-readErr; !errors.Is(err, ErrDisconnected) {
			t.Fatalf("reader ended with %v after %v", err, got)
		}
		if _, err := pool.PowerShell().AddCommand("Get-Date").Invoke(ctx); !errors.Is(err, ErrDisconnected) {
			t.Fatalf("new pipeline while disconnected: %v", err)
		}
		pools, err := ListPools(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(pools, func(p PoolInfo) bool { return p.ID == pool.ID() })
		if i < 0 || pools[i].State != "Disconnected" || !slices.Contains(pools[i].Pipelines, pl.ID()) {
			t.Fatalf("pool not listed as disconnected with its pipeline: %+v", pools)
		}
		t.Logf("listed: %+v", pools[i])
		time.Sleep(3 * time.Second) // the pipeline goes on meanwhile
		if err := pool.Reconnect(ctx); err != nil {
			t.Fatal(err)
		}
		res, err := pl.Wait(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all := slices.Concat(got, res.Output)
		if fmt.Sprint(all) != "[1 2 3 4 5 6]" {
			t.Fatalf("output %v", all)
		}
		if _, err := pool.PowerShell().AddCommand("Get-Date").Invoke(ctx); err != nil {
			t.Fatalf("pool after reconnect: %v", err)
		}
	})

	t.Run("new-client", func(t *testing.T) {
		a, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		pl, err := a.PowerShell().AddScript(`Start-Sleep 2; "finished in $PID"`).Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Disconnect(ctx, 5*time.Minute); err != nil {
			t.Fatal(err)
		}
		id, plID := a.ID(), pl.ID()
		if err := a.Close(ctx); err != nil { // leaves it on the server
			t.Fatal(err)
		}

		pools, err := ListPools(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(pools, func(p PoolInfo) bool { return p.ID == id })
		if i < 0 || pools[i].State != "Disconnected" || pools[i].IdleTimeout != 5*time.Minute {
			t.Fatalf("pool %s not listed as expected: %+v", id, pools)
		}
		b, err := Connect(ctx, cfg, id)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close(ctx)
		res, err := b.Pipeline(plID).Wait(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Output) != 1 {
			t.Fatalf("output %v", res.Output)
		}
		t.Logf("output %v", res.Output)
		res, err = b.PowerShell().AddCommand("Get-Date").Invoke(ctx)
		if err != nil || len(res.Output) != 1 {
			t.Fatalf("new pipeline on the connected pool: %v %v", res, err)
		}
		if err := b.Close(ctx); err != nil {
			t.Fatal(err)
		}
		pools, _ = ListPools(ctx, cfg)
		if slices.ContainsFunc(pools, func(p PoolInfo) bool { return p.ID == id }) {
			t.Fatal("pool still there after Close")
		}
	})
}
