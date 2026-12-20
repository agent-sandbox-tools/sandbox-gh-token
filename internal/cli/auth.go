package cli

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
)

// auth runs ghtkn's device flow for the account's interactive App, then
// checks that the resulting user ID equals the configured one (SPEC 8.1).
func (d *dom) auth(ctx context.Context, account string) error {
	if err := d.requireInteractive(); err != nil {
		return err
	}
	if account == "" {
		return exit.New(exit.Usage, "auth needs --account (a login of the domain's configuration)")
	}
	var in *config.Interactive
	var login string
	for _, a := range d.cfg.Accounts {
		if a.Interactive != nil && strings.EqualFold(a.Login, account) {
			in, login = a.Interactive, a.Login
		}
	}
	if in == nil {
		return exit.New(exit.Usage, "--account names no account with an interactive App in the configuration")
	}
	if err := d.checkGhtknConfig(); err != nil {
		return err
	}
	ctx, stop := interruptible(ctx)
	defer stop()
	r := d.ghtkn()
	err := r.Auth(ctx, in.GhtknApp, d.term())
	if ctx.Err() != nil {
		return exit.New(exit.Locked, "auth was interrupted: a device code that was shown stays pending in the agent for about 15 minutes")
	}
	if err != nil {
		return err
	}
	token, err := r.Get(ctx, in.GhtknApp)
	if err != nil {
		return err
	}
	id, res, err := d.github().GetUserID(ctx, token)
	if err != nil {
		return err
	}
	switch res.Class {
	case github.OK:
	case github.Unauthorized:
		return exit.New(exit.Rejected, "GitHub refused the new user token (HTTP 401): run `auth` again")
	case github.Unavailable, github.RateLimited:
		return exit.New(exit.Unavailable, "GitHub is unavailable (HTTP %d): retry `auth` later to check the user", res.Status)
	default:
		return exit.New(exit.Local, "GitHub answered the user check with an unexpected status (HTTP %d)", res.Status)
	}
	if id != in.UserID {
		return exit.New(exit.State, "authorized as user %d, configuration expects %d: correct user_id in the configuration; ghtkn reuses a valid stored authorization without a device flow, so to authorize as another user remove the file \"%s\" (this App's stored authorization only), then run `auth` again", id, in.UserID, filepath.Join(d.paths.GhtknDir, "tokens", in.ClientID))
	}
	d.say("auth ok: user %d is authorized for account %s (App %s)", id, login, in.GhtknApp)
	return nil
}
