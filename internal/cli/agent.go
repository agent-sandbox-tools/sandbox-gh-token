package cli

import (
	"context"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
)

// startBound is `agent start`'s one budget (the status is polled for up
// to 5 s), the final status call included.
const startBound = 5 * time.Second

// agent runs `agent start|stop|status` for the domain's ghtkn agent.
func (d *dom) agent(ctx context.Context, sub string) error {
	if err := d.requireInteractive(); err != nil {
		return err
	}
	r := d.ghtkn()
	switch sub {
	case "start":
		if err := d.checkGhtknConfig(); err != nil {
			return err
		}
		// One budget for the start, its polling and the final status call;
		// it also covers a status call that hangs.
		sctx, cancel := context.WithTimeout(ctx, startBound)
		defer cancel()
		err := r.AgentStart(sctx)
		var info ghtkn.AgentInfo
		if err == nil {
			info, err = r.AgentInfo(sctx)
		}
		if err != nil && sctx.Err() != nil && ctx.Err() == nil {
			return exit.New(exit.Local, "the ghtkn agent did not start within %d seconds", int(startBound/time.Second))
		}
		if err != nil {
			return err
		}
		if info.State == ghtkn.Stopped {
			return exit.New(exit.Local, "the ghtkn agent did not start")
		}
		return d.reportAgent(info)
	case "stop":
		// A domain never set up has no ghtkn directory, so no agent.
		if !dirExists(d.paths.GhtknDir) {
			d.say("ghtkn agent for domain %s: not running", d.name)
			return nil
		}
		if err := r.AgentStop(ctx); err != nil {
			return err
		}
		d.say("ghtkn agent for domain %s: stopped", d.name)
		return nil
	default: // status
		if !dirExists(d.paths.GhtknDir) {
			d.say("ghtkn agent for domain %s: not running", d.name)
			return nil
		}
		info, err := r.AgentInfo(ctx)
		if err != nil {
			return err
		}
		return d.reportAgent(info)
	}
}

func (d *dom) reportAgent(info ghtkn.AgentInfo) error {
	switch info.State {
	case ghtkn.Stopped:
		d.say("ghtkn agent for domain %s: not running", d.name)
	case ghtkn.Locked:
		d.say("ghtkn agent for domain %s: running, locked: run `unlock`", d.name)
	default:
		switch {
		case info.RefreshKnown && info.Refresh:
			d.say("ghtkn agent for domain %s: running, unlocked, refresh enabled", d.name)
		case info.RefreshKnown:
			d.say("ghtkn agent for domain %s: running, unlocked, refresh disabled: run `lock`, then `unlock`", d.name)
		default:
			d.say("ghtkn agent for domain %s: running, unlocked", d.name)
		}
	}
	return nil
}
