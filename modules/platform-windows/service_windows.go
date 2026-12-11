//go:build windows

package platformwindows

import (
	"context"

	"golang.org/x/sys/windows/svc"
)

type windowsServiceHandler struct {
	parentCtx context.Context
	run       func(context.Context) error
	errCh     chan error
}

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	runCtx, cancel := context.WithCancel(h.parentCtx)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- h.run(runCtx)
	}()

	s <- svc.Status{State: svc.Running, Accepts: accepts}

	for {
		select {
		case err := <-done:
			s <- svc.Status{State: svc.StopPending}
			h.errCh <- err
			s <- svc.Status{State: svc.Stopped}
			if err != nil {
				return false, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}

// RunService integrates with the Windows Service Control Manager (SCM) when launched as a service.
func (c *Collector) RunService(ctx context.Context, run func(context.Context) error) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	svcName := c.cfg.ServiceName
	if svcName == "" {
		svcName = "FSWatchAgent"
	}
	h := &windowsServiceHandler{
		parentCtx: ctx,
		run:       run,
		errCh:     make(chan error, 1),
	}
	if err := svc.Run(svcName, h); err != nil {
		return true, err
	}
	select {
	case runErr := <-h.errCh:
		return true, runErr
	default:
		return true, nil
	}
}
