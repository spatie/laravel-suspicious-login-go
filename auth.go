package suspiciouslogin

import (
	"errors"
	"fmt"
	"reflect"

	"go.laravel.com/auth"
	"go.laravel.com/model"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// LoginOptions supplies metadata without requiring model identity bookkeeping.
type LoginOptions struct {
	Guard      string
	Properties map[string]any
}

// RecordSuccessfulLogin records a saved user model before issuing credentials.
// Identity uses the model's primary key and MorphName, never its route key.
func RecordSuccessfulLogin[M any](r *web.Request, user *M, options LoginOptions) (*LoginAttempt, error) {
	identity, err := modelUser(user)
	if err != nil {
		return nil, err
	}
	return From(r).RecordSuccessfulLogin(r, Login{User: identity, Guard: options.Guard, Properties: options.Properties})
}

// RecordFailedLogin records a failed login. A nil user represents an unknown account.
// Never pass the password as identifier or in options.Properties.
func RecordFailedLogin[M any](r *web.Request, user *M, identifier string, options LoginOptions) (*LoginAttempt, error) {
	var identity User
	if user != nil {
		var err error
		identity, err = modelUser(user)
		if err != nil {
			return nil, err
		}
	}
	return From(r).RecordFailedLogin(r, Login{User: identity, Guard: options.Guard, Properties: options.Properties}, identifier)
}

func modelUser[M any](user *M) (User, error) {
	if user == nil {
		return User{}, errors.New("suspiciouslogin: a saved user model is required")
	}
	key := model.Keys([]M{*user})[0]
	if key == nil || reflect.ValueOf(key).IsZero() {
		return User{}, errors.New("suspiciouslogin: a saved user model is required")
	}
	return User{Type: model.MorphName[M](), ID: fmt.Sprint(key)}, nil
}

// Authenticator wraps native authentication to record and assess login history.
// Use these helpers instead of auth.Attempt/Login to enable package recording.
// Users must be the same provider configured on the host application.
type Authenticator[U auth.Authenticatable] struct {
	Users auth.Users[U]
	// Identify overrides native model identity for custom non-model providers.
	// Leave it nil to use the model's primary key and MorphName.
	Identify func(*U) User
	Guard    string
	ErrorKey string
}

func (a Authenticator[U]) Attempt(r *web.Request, identifier, password string, remember bool) error {
	if a.Users == nil {
		return errors.New("suspiciouslogin: Authenticator requires Users")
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
			identity, err = a.identity(known)
			if err != nil {
				return err
			}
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
	if user == nil {
		return errors.New("suspiciouslogin: Login requires a user")
	}
	if err := auth.Login(r, user, remember); err != nil {
		return err
	}
	s := From(r)
	if !s.Config.Enabled {
		return nil
	}
	identity, err := a.identity(user)
	if err == nil {
		_, err = s.RecordSuccessfulLogin(r, Login{User: identity, Guard: a.Guard})
	}
	if err != nil {
		// An assessment or persistence failure must not leave an unassessed session signed in.
		return errors.Join(err, auth.Logout(r))
	}
	return nil
}

func (a Authenticator[U]) identity(user *U) (User, error) {
	if a.Identify != nil {
		return a.Identify(user), nil
	}
	return modelUser(user)
}
