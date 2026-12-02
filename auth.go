package suspiciouslogin

import (
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Authenticator wraps native authentication because Laravel Go v0.1.0 emits no
// login or failed-login events. Use these helpers instead of auth.Attempt/Login.
// Users must be the same provider configured on the host application.
type Authenticator[U any] struct {
	Users    auth.Users[U]
	Identify func(*U) User
	Guard    string
	ErrorKey string
}

func (a Authenticator[U]) Attempt(r *web.Request, identifier, password string, remember bool) error {
	if a.Users == nil || a.Identify == nil {
		return errors.New("suspiciouslogin: Authenticator requires Users and Identify")
	}
	user, err := auth.Validate[U](r, identifier, password)
	if err != nil {
		return err
	}
	if user != nil {
		return a.Login(r, user, remember)
	}
	s := From(r)
	if s.Config.Enabled {
		known, err := a.Users.FindForLogin(r, identifier)
		if err != nil {
			return err
		}
		identity := User{}
		if known != nil {
			identity = a.Identify(known)
		}
		if _, err := s.RecordFailedLogin(r, Login{User: identity, Guard: a.Guard}, identifier); err != nil {
			return err
		}
	}
	key := a.ErrorKey
	if key == "" {
		key = "email"
	}
	return &web.InputError{Fields: validation.Errors{{Field: key, Messages: []string{"These credentials do not match our records."}}}}
}

func (a Authenticator[U]) Login(r *web.Request, user *U, remember bool) error {
	if a.Identify == nil || user == nil {
		return errors.New("suspiciouslogin: Login requires a user and Identify")
	}
	if err := auth.Login(r, user, remember); err != nil {
		return err
	}
	s := From(r)
	if !s.Config.Enabled {
		return nil
	}
	_, err := s.RecordSuccessfulLogin(r, Login{User: a.Identify(user), Guard: a.Guard})
	if err != nil {
		// An assessment or persistence failure must not leave an unassessed session signed in.
		return errors.Join(err, auth.Logout(r))
	}
	return nil
}
