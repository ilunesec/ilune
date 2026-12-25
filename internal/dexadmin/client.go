// Package dexadmin manages the local accounts in Dex, the bundled sign-in
// provider, through its gRPC API with mutual TLS.
//
// Ilune never stores a password. To set a password, it sends Dex only the bcrypt
// hash. When Ilune generates a password, for a new account or a reset, it
// returns it to the caller once. To check a password, Ilune sends it to Dex.
package dexadmin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/api/v2"
	"golang.org/x/crypto/bcrypt"
)

// Errors about local accounts that a caller can act on. Only the messages below
// are safe to show. ErrPasswordSessionsKept, ErrLockSessionsKept and
// ErrLockPasswordKept are returned with Dex's own error, which is not.
var (
	ErrNotFound = errors.New("no such local account")
	ErrExists   = errors.New("a local account with this email already exists")
	// ErrPasswordSessionsKept means that the password changed, but the old
	// sessions could not be ended.
	ErrPasswordSessionsKept = errors.New("the password changed, but ending the account's sessions " +
		"failed; change it again to end them")
	// ErrLockSessionsKept means that the account is locked, so no password
	// works, but its old sessions could not be ended.
	ErrLockSessionsKept = errors.New("the account is locked, but ending its sessions failed; " +
		"disable it again to end them")
	// ErrLockPasswordKept means that the sessions ended, but the password could
	// not be changed. The old password still works.
	ErrLockPasswordKept = errors.New("the account's sessions ended, but Dex did not change its " +
		"password, so the old one still works; disable it again to lock it")
)

// hashCost is the bcrypt cost that Dex recommends. Dex accepts 10 to 16. Only
// tests change it, because this cost is very slow with the race detector.
var hashCost = 12

const (
	// 24 random bytes make a 32-character password.
	passwordBytes = 24
	// lockFollowUpTimeout limits ending the sessions after a failed password
	// change. It has its own limit because the change may have failed when the
	// request was cancelled.
	lockFollowUpTimeout = 30 * time.Second
)

// Config is how to reach Dex's gRPC API.
type Config struct {
	// Addr is host:port. The host must match Dex's certificate.
	Addr     string
	CAFile   string
	CertFile string
	KeyFile  string
}

// Client administers Dex's local accounts.
type Client struct {
	dex   api.DexClient
	conns *reloadingConn
}

// Dial returns a client for Dex. Nothing is sent until the first call. It fails
// if the certificate files cannot be used. Each call reads the files again, so
// renewed certificates are used without restarting ilune-server.
func Dial(config Config) (*Client, error) {
	host, _, err := net.SplitHostPort(config.Addr)
	if err != nil {
		return nil, fmt.Errorf("the Dex gRPC address %q: %w", config.Addr, err)
	}
	conns := &reloadingConn{config: config, host: host}
	active, err := conns.acquire()
	if err != nil {
		return nil, err
	}
	active.calls.Done()
	return &Client{dex: api.NewDexClient(conns), conns: conns}, nil
}

// Close releases the connection.
func (c *Client) Close() error {
	return c.conns.close()
}

// Create adds a local account and returns its user ID and password. The
// password is not stored.
func (c *Client) Create(ctx context.Context, email, username string) (string, string, error) {
	userID, err := randomText(16)
	if err != nil {
		return "", "", err
	}
	password, hash, err := newPassword()
	if err != nil {
		return "", "", err
	}
	response, err := c.dex.CreatePassword(ctx, &api.CreatePasswordReq{Password: &api.Password{
		Email: email, Username: username, UserId: userID, Hash: hash,
	}})
	if err != nil {
		return "", "", fmt.Errorf("create the local account in Dex: %w", err)
	}
	if response.GetAlreadyExists() {
		return "", "", ErrExists
	}
	return userID, password, nil
}

// ResetPassword ends the account's sessions, then sets and returns a new
// password. In this order, a failure never leaves a new password that nobody
// received.
func (c *Client) ResetPassword(ctx context.Context, userID string) (string, error) {
	password, hash, err := newPassword()
	if err != nil {
		return "", err
	}
	email, err := c.email(ctx, userID)
	if err != nil {
		return "", err
	}
	if err := c.endSessions(ctx, userID); err != nil {
		return "", err
	}
	if err := c.updateHash(ctx, email, hash); err != nil {
		return "", err
	}
	return password, nil
}

// SetPassword sets a password that the owner chose, then ends their sessions.
// Dex receives only the hash. The password is changed first, because the owner
// already knows it. If Dex refuses the change, the sessions are kept.
func (c *Client) SetPassword(ctx context.Context, userID, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
	if err != nil {
		return fmt.Errorf("hash the password: %w", err)
	}
	changeErr, endErr := c.changeThenEndSessions(ctx, userID, hash)
	if changeErr != nil {
		return changeErr
	}
	if endErr != nil {
		return fmt.Errorf("%w: %w", ErrPasswordSessionsKept, endErr)
	}
	return nil
}

// VerifyPassword reports whether the password is correct.
func (c *Client) VerifyPassword(ctx context.Context, userID, password string) (bool, error) {
	email, err := c.email(ctx, userID)
	if err != nil {
		return false, err
	}
	response, err := c.dex.VerifyPassword(ctx, &api.VerifyPasswordReq{
		Email: email, Password: password,
	})
	if err != nil {
		return false, fmt.Errorf("check the password in Dex: %w", err)
	}
	if response.GetNotFound() {
		return false, ErrNotFound
	}
	return response.GetVerified(), nil
}

// Lock stops an account from signing in, because Dex cannot disable accounts.
// It replaces the password with one that nobody knows, then ends the sessions.
// A password reset unlocks the account.
//
// The password is changed first, so that the old one cannot start a new
// session. If the change fails, Lock still tries to end the sessions. If both
// fail, it returns both errors and the account may stay signed in. An account
// that Dex no longer has needs no password change.
func (c *Client) Lock(ctx context.Context, userID string) error {
	_, hash, err := newPassword()
	if err != nil {
		return err
	}
	changeErr, endErr := c.changeThenEndSessions(ctx, userID, hash)
	if changeErr != nil {
		return c.endSessionsAfterFailedLock(ctx, userID, changeErr)
	}
	if endErr != nil {
		return fmt.Errorf("%w: %w", ErrLockSessionsKept, endErr)
	}
	return nil
}

// endSessionsAfterFailedLock ends the sessions when Lock could not change the
// password. It runs even if ctx is cancelled. It succeeds if Dex no longer has
// the account and the sessions end.
func (c *Client) endSessionsAfterFailedLock(
	ctx context.Context, userID string, changeErr error,
) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockFollowUpTimeout)
	defer cancel()
	endErr := c.endSessions(ctx, userID)
	gone := errors.Is(changeErr, ErrNotFound)
	switch {
	case endErr != nil && gone:
		return fmt.Errorf("%w: %w", ErrLockSessionsKept, endErr)
	case endErr != nil:
		return errors.Join(changeErr, endErr)
	case gone:
		return nil
	default:
		return fmt.Errorf("%w: %w", ErrLockPasswordKept, changeErr)
	}
}

// changeThenEndSessions changes the password hash, then ends the sessions. If
// the change fails, changeErr is set and the sessions are kept. endErr is set
// if ending them failed.
func (c *Client) changeThenEndSessions(
	ctx context.Context, userID string, hash []byte,
) (changeErr, endErr error) {
	email, err := c.email(ctx, userID)
	if err != nil {
		return err, nil
	}
	if err := c.updateHash(ctx, email, hash); err != nil {
		return err, nil
	}
	return nil, c.endSessions(ctx, userID)
}

func (c *Client) updateHash(ctx context.Context, email string, hash []byte) error {
	response, err := c.dex.UpdatePassword(ctx, &api.UpdatePasswordReq{Email: email, NewHash: hash})
	if err != nil {
		return fmt.Errorf("change the password in Dex: %w", err)
	}
	if response.GetNotFound() {
		return ErrNotFound
	}
	return nil
}

func (c *Client) endSessions(ctx context.Context, userID string) error {
	if _, err := c.dex.TerminateSessionsByUser(ctx, &api.TerminateSessionsByUserReq{
		UserId: userID,
	}); err != nil {
		return fmt.Errorf("end the account's Dex sessions: %w", err)
	}
	return nil
}

// ResetMFA removes an account's one-time code, for when a device is lost. The
// user sets up a new one at the next sign-in. An account without a code is not
// an error.
func (c *Client) ResetMFA(ctx context.Context, userID string) error {
	if _, err := c.email(ctx, userID); err != nil {
		return err
	}
	if _, err := c.dex.ResetMFA(ctx, &api.ResetMFAReq{
		UserId: userID, ConnectorId: localConnector,
	}); err != nil {
		return fmt.Errorf("reset the one-time code in Dex: %w", err)
	}
	return nil
}

// MFAEnrolments returns the local accounts that have confirmed a one-time code,
// by user ID. The time is when the first code was created, or zero if Dex did
// not record it. Accounts without a confirmed code are not included.
func (c *Client) MFAEnrolments(ctx context.Context) (map[string]time.Time, error) {
	response, err := c.dex.ListUserIdentities(ctx, &api.ListUserIdentitiesReq{})
	if err != nil {
		return nil, fmt.Errorf("list Dex's user identities: %w", err)
	}
	enrolled := map[string]time.Time{}
	for _, identity := range response.GetIdentities() {
		if identity.GetConnectorId() != localConnector {
			continue
		}
		if at, ok := firstConfirmed(identity.GetMfaDevices()); ok {
			enrolled[identity.GetUserId()] = at
		}
	}
	return enrolled, nil
}

// firstConfirmed reports whether there is a confirmed one-time code, and when
// the first one was created.
func firstConfirmed(devices []*api.MFADeviceInfo) (time.Time, bool) {
	var first time.Time
	confirmed := false
	for _, device := range devices {
		secret := device.GetMfaSecret()
		if !secret.GetConfirmed() {
			continue
		}
		confirmed = true
		if secret.GetCreatedAt() <= 0 {
			continue
		}
		at := time.Unix(secret.GetCreatedAt(), 0).UTC()
		if first.IsZero() || at.Before(first) {
			first = at
		}
	}
	return first, confirmed
}

// Delete removes an account, with its identity, sessions and one-time code.
func (c *Client) Delete(ctx context.Context, userID string) error {
	email, err := c.email(ctx, userID)
	if err != nil {
		return err
	}
	if _, err := c.dex.DeleteUserIdentity(ctx, &api.DeleteUserIdentityReq{
		UserId: userID, ConnectorId: localConnector,
	}); err != nil {
		return fmt.Errorf("delete the account's identity in Dex: %w", err)
	}
	// An account that never signed in has only a password. For other accounts,
	// deleting the identity already removed it, so "not found" is not an error.
	if _, err := c.dex.DeletePassword(ctx, &api.DeletePasswordReq{Email: email}); err != nil {
		return fmt.Errorf("delete the local account in Dex: %w", err)
	}
	return nil
}

// SubjectsByEmail returns the sorted subjects of everyone Dex knows by this
// email, ignoring case. It includes the local account, and people whose
// provider verified the address. An unverified address is ignored, because it
// could be anyone's. Dex keeps the address from the last sign-in, so it can be
// out of date.
func (c *Client) SubjectsByEmail(ctx context.Context, email string) ([]string, error) {
	passwords, err := c.dex.ListPasswords(ctx, &api.ListPasswordReq{})
	if err != nil {
		return nil, fmt.Errorf("list Dex's local accounts: %w", err)
	}
	identities, err := c.dex.ListUserIdentities(ctx, &api.ListUserIdentitiesReq{})
	if err != nil {
		return nil, fmt.Errorf("list Dex's user identities: %w", err)
	}
	email = strings.ToLower(email)
	var subjects []string
	for _, password := range passwords.GetPasswords() {
		if strings.ToLower(password.GetEmail()) == email {
			subjects = append(subjects, Subject(password.GetUserId()))
		}
	}
	subjects = append(subjects, providerSubjects(identities.GetIdentities(), email)...)
	slices.Sort(subjects)
	return subjects, nil
}

// providerSubjects returns the subjects of people from other providers with
// this verified, lowercase email address.
func providerSubjects(identities []*api.UserIdentity, email string) []string {
	var subjects []string
	for _, identity := range identities {
		connector := identity.GetConnectorId()
		if connector != localConnector && identity.GetEmailVerified() &&
			strings.ToLower(identity.GetEmail()) == email {
			subjects = append(subjects, subjectOf(identity.GetUserId(), connector))
		}
	}
	return subjects
}

// Dex identifies a password by email address, not user ID.
func (c *Client) email(ctx context.Context, userID string) (string, error) {
	response, err := c.dex.ListPasswords(ctx, &api.ListPasswordReq{})
	if err != nil {
		return "", fmt.Errorf("list Dex's local accounts: %w", err)
	}
	for _, password := range response.GetPasswords() {
		if password.GetUserId() == userID {
			return password.GetEmail(), nil
		}
	}
	return "", ErrNotFound
}

func newPassword() (string, []byte, error) {
	password, err := randomText(passwordBytes)
	if err != nil {
		return "", nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
	if err != nil {
		return "", nil, fmt.Errorf("hash the password: %w", err)
	}
	return password, hash, nil
}

func randomText(size int) (string, error) {
	random := make([]byte, size)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}
