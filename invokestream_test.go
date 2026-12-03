package psrp

import (
	"iter"
	"testing"
	"time"
)

// The pipeline fails while the input sequence waits for its producer.
func TestInvokeStreamFailsEarly(t *testing.T) {
	_, pool, ctx := openFake(t)
	block := make(chan struct{})
	defer close(block)
	seq := iter.Seq[any](func(yield func(any) bool) {
		if !yield("x") {
			return
		}
		<-block // a slow producer (network, file, user)
	})
	done := make(chan error, 1)
	go func() { _, err := pool.PowerShell().AddCommand("Throw").InvokeStream(ctx, seq); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("InvokeStream did not return after the pipeline failed")
	}
}
