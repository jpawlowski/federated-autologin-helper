package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jpawlowski/federated-autologin-helper/internal/app"
	"github.com/jpawlowski/federated-autologin-helper/internal/privacy"
)

// userCommand handles the subject-rights operations.
//
// They exist as commands as well as interface actions because they are occasionally
// needed when the interface is not reachable, and because a scripted export is what a
// data protection officer will actually ask for.
func userCommand(ctx context.Context, args []string, out *os.File) error {
	if len(args) == 0 {
		return errors.New("user requires a subcommand: export, erase or purge")
	}

	action := args[0]
	subject := flagValue(args, "--sub")
	if subject == "" {
		return errors.New("--sub <principal id> is required")
	}

	return withApp(ctx, func(a *app.App) error {
		s := privacy.NewSubject(a.DB.DB)

		switch action {
		case "export":
			export, err := s.Export(ctx, subject)
			if err != nil {
				return err
			}
			raw, err := privacy.MarshalExport(export)
			if err != nil {
				return err
			}
			_, err = out.Write(append(raw, '\n'))
			return err

		case "erase":
			result, err := s.Erase(ctx, subject, "command line")
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "removed the personal record; %d audit event(s) and %d usage record(s) now refer to %s\n",
				result.AuditEventsPseudonymised, result.AttemptsPseudonymised, result.Surrogate)
			fmt.Fprintln(out, "the access record remains countable and names nobody")
			return nil

		case "purge":
			reason := flagValue(args, "--reason")
			if reason == "" {
				return errors.New("purge requires --reason: it is recorded, and it is what makes the gap in the access log explicable")
			}
			result, err := s.Purge(ctx, subject, "command line", reason)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "permanently removed %d audit event(s) for %s\n",
				result.AuditEventsRemoved, result.Surrogate)
			fmt.Fprintln(out, "a record of this purge remains, naming nobody")
			return nil

		default:
			return fmt.Errorf("unknown user subcommand %q", action)
		}
	})
}

func flagValue(args []string, name string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}
