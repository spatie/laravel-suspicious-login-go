package suspiciouslogin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/mail"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

type NotifyUserAction struct{}

func (NotifyUserAction) Execute(ctx context.Context, s *Service, a *LoginAttempt) error {
	if s.Config.Email == nil {
		return nil
	}
	address, err := s.Config.Email(ctx, a.UserReference())
	if err != nil || address == "" {
		return err
	}
	return mail.Use(s.Config.Mailer).To(mail.Addr(address)).OnConnection(s.Config.QueueConnection).OnQueue(s.Config.Queue).Queue(ctx, s.Config.Mailable(ctx, *a))
}

// BlockLoginAction persists the block, emits Blocked and logs out before Respond.
// For stateless authentication supply Logout to reject issuance or revoke credentials.
type BlockLoginAction struct {
	ErrorKey, Message string
	Logout            func(context.Context) error
	Respond           func(*LoginAttempt) error
}

func (b BlockLoginAction) Execute(ctx context.Context, s *Service, a *LoginAttempt) error {
	a.Blocked = true
	if err := s.Store.Save(ctx, a); err != nil {
		return err
	}
	if err := event.Dispatch(ctx, Blocked{*a}); err != nil {
		return err
	}
	logout := b.Logout
	if logout == nil {
		logout = func(ctx context.Context) error {
			r, ok := ctx.(*web.Request)
			if !ok {
				return errors.New("suspiciouslogin: blocking outside a request requires Logout")
			}
			return auth.Logout(r)
		}
	}
	if err := logout(ctx); err != nil {
		return err
	}
	if b.Respond != nil {
		if err := b.Respond(a); err != nil {
			return err
		}
		return errors.New("suspiciouslogin: a blocked response must return an error")
	}
	key, message := b.ErrorKey, b.Message
	if key == "" {
		key = "email"
	}
	if message == "" {
		message = "We blocked this login because it looked suspicious. Please contact support if this was you."
	}
	return &web.InputError{Fields: validation.Errors{{Field: key, Messages: []string{message}}}}
}

// SuspiciousLoginMail uses plain text, so user agents and custom reasons cannot inject HTML.
// Supply Config.Mailable to replace it with a native mailable and view.
type SuspiciousLoginMail struct {
	Attempt LoginAttempt
	AppName string
}

func (m SuspiciousLoginMail) Build(_ context.Context) mail.Message {
	a := m.Attempt
	place := "Unknown"
	if a.CountryCode != "" {
		place = a.CountryCode
		if a.City != "" {
			place = a.City + ", " + place
		}
	}
	device := a.UserAgent
	if device == "" {
		device = "Unknown"
	}
	body := fmt.Sprintf("We noticed a suspicious login to your account.\n\nTime: %s\nIP address: %s\nLocation: %s\nDevice: %s\n", a.CreatedAt.Format("Mon, Jan 2, 2006 3:04 PM MST"), a.IPAddress, place, device)
	if a.Reasons != nil && len(a.Reasons.V) > 0 {
		body += "\nWhy this login looks unusual:\n"
		for _, reason := range a.Reasons.V {
			body += "- " + reason.Reason + "\n"
		}
	}
	body += "\nIf this wasn't you, change your password right away."
	return mail.Message{Subject: "Suspicious login to your " + strings.TrimSpace(m.AppName) + " account", Text: body}
}
