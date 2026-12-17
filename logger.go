package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
)

// newLogger returns a JSON logger that keeps the line format of the original
// TypeScript version ({"timestamp", "level", "message", ...fields}), writing
// errors to stderr and everything else to stdout.
func newLogger(stdout, stderr io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				a.Key = "timestamp"
				a.Value = slog.StringValue(a.Value.Time().UTC().Format("2006-01-02T15:04:05.000Z"))
			case slog.LevelKey:
				a.Value = slog.StringValue(strings.ToLower(a.Value.String()))
			case slog.MessageKey:
				a.Key = "message"
			}
			return a
		},
	}
	return slog.New(levelSplitHandler{
		out: slog.NewJSONHandler(stdout, opts),
		err: slog.NewJSONHandler(stderr, opts),
	})
}

type levelSplitHandler struct {
	out slog.Handler
	err slog.Handler
}

func (h levelSplitHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.out.Enabled(ctx, level)
}

func (h levelSplitHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		return h.err.Handle(ctx, r)
	}
	return h.out.Handle(ctx, r)
}

func (h levelSplitHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return levelSplitHandler{out: h.out.WithAttrs(attrs), err: h.err.WithAttrs(attrs)}
}

func (h levelSplitHandler) WithGroup(name string) slog.Handler {
	return levelSplitHandler{out: h.out.WithGroup(name), err: h.err.WithGroup(name)}
}
