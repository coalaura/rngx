package provider

import (
	"context"
	"runtime"
	"sync"
)

const (
	schedulerSamples = 256
	threadSamples    = 32
)

func appendScheduler(sources []Source) []Source {
	sources = append(sources,
		Source{Name: "goroutine-wakeup", Group: "cpu-timing", Kind: Observation, observe: wakeup},
		Source{Name: "channel-handoff", Group: "cpu-timing", Kind: Observation, observe: handoff(false)},
		Source{Name: "mutex-contention", Group: "cpu-timing", Kind: Observation, observe: contention},
	)

	if runtime.GOOS != "js" && runtime.GOOS != "wasip1" {
		sources = append(sources, Source{Name: "thread-roundtrip", Group: "cpu-timing", Kind: Observation, observe: handoff(true)})
	}

	return sources
}

// Every exchange completes before checking cancellation. Only the measuring
// goroutine decides when to stop; it always releases and joins its peer.
func wakeup(ctx context.Context, result *Result) error {
	defer beginWorkload()()

	err := ctx.Err()
	if err != nil {
		return err
	}

	method, read := counter()
	result.Method = method + ", condition wake and acknowledge"

	condition := sync.NewCond(new(sync.Mutex))

	var (
		peer    sync.WaitGroup
		stopped bool
	)

	condition.L.Lock()

	peer.Go(func() {
		condition.L.Lock()
		defer condition.L.Unlock()

		for !stopped {
			condition.Signal()
			condition.Wait()
		}
	})

	condition.Wait()

	err = measureAdaptive(ctx, result, read, schedulerSamples, func() {
		condition.Signal()
		condition.Wait()
	})

	stopped = true

	condition.Signal()
	condition.L.Unlock()

	peer.Wait()

	return err
}

func handoff(pinned bool) func(context.Context, *Result) error {
	return func(ctx context.Context, result *Result) error {
		defer beginWorkload()()

		err := ctx.Err()
		if err != nil {
			return err
		}

		method, read := counter()
		result.Method = method + ", channel round trip"

		count := schedulerSamples

		if pinned {
			// Distinct OS threads, not necessarily different cores.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			result.Method += ", locked threads"
			count = threadSamples
		}

		request := make(chan struct{})
		reply := make(chan struct{})

		var peer sync.WaitGroup

		peer.Go(func() {
			if pinned {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
			}

			for range request {
				reply <- struct{}{}
			}
		})

		exchange := func() {
			request <- struct{}{}
			<-reply
		}

		exchange() // exclude worker startup from calibration
		err = measureAdaptive(ctx, result, read, count, exchange)
		close(request)
		peer.Wait()

		return err
	}
}

func contention(ctx context.Context, result *Result) error {
	defer beginWorkload()()

	err := ctx.Err()
	if err != nil {
		return err
	}

	method, read := counter()
	result.Method = method + ", contested mutex transfer"

	var (
		mutex     sync.Mutex
		peer      sync.WaitGroup
		transfers int
	)

	request := make(chan struct{})
	held := make(chan struct{})
	release := make(chan struct{}, 1)

	peer.Go(func() {
		for range request {
			mutex.Lock()
			transfers++
			held <- struct{}{}
			<-release
			mutex.Unlock()
		}
	})

	err = measureAdaptive(ctx, result, read, schedulerSamples, func() {
		request <- struct{}{}
		<-held

		// Queue the release without yielding so Lock competes with the owner.
		release <- struct{}{}

		mutex.Lock()
		transfers--
		mutex.Unlock()
	})

	close(request)
	peer.Wait()

	if transfers != 0 {
		return ErrUnavailable
	}

	return err
}
