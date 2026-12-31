package watch

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/warm3snow/praesul/pkg/store"
)

// Options configures an interactive dashboard session.
type Options struct {
	// Refresh is the auto-refresh interval (default 1s).
	Refresh time.Duration
	// Once prints a single snapshot and exits.
	Once bool
	// NoColor disables ANSI colors.
	NoColor bool
	// In and Out override stdin/stdout (used by tests).
	In  io.Reader
	Out io.Writer
}

func (o *Options) normalize() {
	if o.Refresh <= 0 {
		o.Refresh = time.Second
	}
	if o.In == nil {
		o.In = os.Stdin
	}
	if o.Out == nil {
		o.Out = os.Stdout
	}
}

func terminalFile(v any) (*os.File, bool) {
	f, ok := v.(*os.File)
	if !ok {
		return nil, false
	}
	return f, term.IsTerminal(int(f.Fd()))
}

func terminalSize(out io.Writer) (int, int) {
	if f, ok := terminalFile(out); ok {
		if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 && h > 0 {
			return w, h
		}
	}
	return 110, 35
}

// RunPreflight starts the interactive Preflight dashboard.
func RunPreflight(ctx context.Context, st *store.Store, opts Options) error {
	return runDashboard(ctx, opts, 4, func(width, height, tab int, noColor bool, interval time.Duration) (string, error) {
		snap, err := LoadPreflight(ctx, st)
		if err != nil {
			return "", err
		}
		return RenderPreflight(snap, width, height, tab, interval, noColor), nil
	})
}

// RunRuntime starts the interactive Runtime dashboard.
func RunRuntime(ctx context.Context, st *store.Store, opts Options) error {
	return runDashboard(ctx, opts, 5, func(width, height, tab int, noColor bool, interval time.Duration) (string, error) {
		snap, err := LoadRuntime(ctx, st)
		if err != nil {
			return "", err
		}
		return RenderRuntime(snap, width, height, tab, interval, noColor), nil
	})
}

func runDashboard(ctx context.Context, opts Options, numTabs int, render func(width, height, tab int, noColor bool, interval time.Duration) (string, error)) error {
	opts.normalize()
	inFile, inTTY := terminalFile(opts.In)
	outFile, outTTY := terminalFile(opts.Out)

	if opts.Once || !inTTY || !outTTY {
		width, height := terminalSize(opts.Out)
		noColor := opts.NoColor || !outTTY
		frame, err := render(width, height, 0, noColor, opts.Refresh)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(opts.Out, frame)
		return err
	}

	oldState, err := term.MakeRaw(int(inFile.Fd()))
	if err != nil {
		return err
	}
	fmt.Fprint(outFile, "\x1b[?1049h\x1b[?25l")
	defer func() {
		fmt.Fprint(outFile, "\x1b[?25h\x1b[?1049l")
		_ = term.Restore(int(inFile.Fd()), oldState)
	}()

	keyCh := make(chan byte, 16)
	go func() {
		defer close(keyCh)
		br := bufio.NewReader(opts.In)
		for {
			b, err := br.ReadByte()
			if err != nil {
				return
			}
			select {
			case keyCh <- b:
			case <-ctx.Done():
				return
			}
		}
	}()

	tab := 0
	renderNow := func() {
		width, height := terminalSize(opts.Out)
		frame, rerr := render(width, height, tab, opts.NoColor, opts.Refresh)
		if rerr != nil {
			frame = fmt.Sprintf("Praesul · watch\n\n  error: %v\n\n  q quit · r refresh", rerr)
		}
		fmt.Fprint(outFile, "\x1b[H\x1b[2J", frame)
	}

	ticker := time.NewTicker(opts.Refresh)
	defer ticker.Stop()
	renderNow()
	for {
		select {
		case <-ctx.Done():
			return nil
		case b, ok := <-keyCh:
			if !ok {
				return nil
			}
			switch b {
			case 'q', 'Q', 3:
				return nil
			case 'r', 'R':
				renderNow()
			case '\t':
				tab = (tab + 1) % numTabs
				renderNow()
			default:
				if b >= '1' && b <= '9' {
					idx := int(b - '1')
					if idx < numTabs {
						tab = idx
						renderNow()
					}
				}
			}
		case <-ticker.C:
			renderNow()
		}
	}
}
