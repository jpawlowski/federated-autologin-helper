package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jpawlowski/federated-autologin-helper/internal/app"
	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
)

// breakGlassCommand enrols the first owner, before any identity provider exists.
//
// This is genuinely last-resort: it grants the highest privilege in the system from a
// shell. That is defensible only because shell access to the container is equivalent to
// full control anyway — and the documentation says so plainly rather than implying
// otherwise.
func breakGlassCommand(ctx context.Context, args []string, out *os.File) error {
	if len(args) == 0 || args[0] != "enrol" {
		return errors.New("breakglass requires the subcommand: enrol")
	}

	name := flagValue(args, "--name")
	if name == "" {
		return errors.New("breakglass enrol requires --name \"Full Name\"")
	}
	email := flagValue(args, "--email")

	return withApp(ctx, func(a *app.App) error {
		if !a.BreakGlass.Enabled() {
			return errors.New("break-glass access is not enabled; set FALH_BREAKGLASS_ENABLED=true and FALH_PUBLIC_URL first")
		}

		existing, err := a.BreakGlass.OwnerCount(ctx)
		if err != nil {
			return err
		}

		// After the first owner exists this path is no longer bootstrap, it is a
		// bypass. It stays available — all owners can lose their keys — but it has to
		// be asked for deliberately and it is recorded as a critical event.
		if existing > 0 && !hasFlag(args, "--i-am-locked-out") {
			return fmt.Errorf(
				"%d owner(s) already hold a passkey; enrol further owners from the administration interface. "+
					"If every owner has lost their key, repeat with --i-am-locked-out: it is recorded as a security event",
				existing)
		}

		id, err := a.Principals.BootstrapOwner(ctx, name, email)
		if err != nil {
			return err
		}

		token, err := a.BreakGlass.IssueEnrolmentToken(ctx, id)
		if err != nil {
			return err
		}

		action := audit.ActionBreakGlassEnrol
		detail := "bootstrap owner created from the command line"
		if existing > 0 {
			detail = "further owner created from the command line after a lockout was declared"
		}
		_ = a.Recorder.Record(ctx, audit.Event{
			Action:     action,
			ActorLabel: name,
			AuthMethod: "passkey",
			Result:     "ok",
			Detail:     detail,
		})

		fmt.Fprintf(out, "Owner %q created.\n\n", name)
		fmt.Fprintf(out, "Open this within %d minutes to register a passkey:\n\n  %s/admin/breakglass/enrol?token=%s\n\n",
			int(app.EnrolmentWindow.Minutes()), a.Config.PublicURL, token)
		fmt.Fprintln(out, "Two owners must each hold a passkey. One is a single point of failure:")
		fmt.Fprintln(out, "a lost or broken security key would lock this deployment out permanently.")

		if existing == 0 {
			fmt.Fprintln(out, "\nEnrol a second owner before relying on this.")
		}
		return nil
	})
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}
