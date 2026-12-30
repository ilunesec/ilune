package fetch

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"runtime"
	"slices"
	"syscall"

	"github.com/ilunesec/ilune/internal/noresponse"
	"github.com/ilunesec/ilune/record"
)

// SignInError is a failure to get a credential from an identity provider
// outside the source, such as Microsoft Entra ID or the AWS credential chain. A
// connection failure there says nothing about the source, so the unit's reason
// is ReasonSignInFailed, never unreachable.
type SignInError struct{ Err error }

func (e *SignInError) Error() string { return e.Err.Error() }
func (e *SignInError) Unwrap() error { return e.Err }

// RefusedSignInError is a sign-in that another try cannot help, such as one
// that the identity provider refused because of a wrong secret. Client then
// fails at once. A wrong password sent again can lock the account.
//
// It is separate from SignInError because a source can sign in on its own host.
// Such a failure is no SignInError, but must also be sent only once. SignInError
// says where a sign-in failed, and this says that another try cannot help. So
// it does not change the unit's reason.
//
// Use it only when that is certain. A timeout, a DNS failure or a busy provider
// can pass.
type RefusedSignInError struct{ Err error }

func (e *RefusedSignInError) Error() string { return e.Err.Error() }
func (e *RefusedSignInError) Unwrap() error { return e.Err }

// Windows has its own socket error numbers. syscall.ECONNREFUSED and the others
// do not match them there.
const (
	errWSAConnRefused syscall.Errno = 10061
	errWSANetUnreach  syscall.Errno = 10051
	errWSAHostUnreach syscall.Errno = 10065
)

// The net.OpError operations of a connection to the source and to a proxy.
const (
	opDial         = "dial"
	opProxyConnect = "proxyconnect"
)

// unreachable reports whether err shows that the source never answered, and
// why, if Ilune can tell. It checks only the type of the error, never its text,
// because the text includes the address and can quote a proxy or server. If the
// proxy cannot be reached, the source is unreachable with no cause, because the
// cause would be about the proxy.
func unreachable(err error) (record.Cause, bool) {
	if !errors.As(err, new(*noresponse.Error)) || errors.As(err, new(*SignInError)) {
		return "", false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == opProxyConnect {
		return "", true
	}
	if cause := causeOf(err); cause != "" {
		return cause, true
	}
	return "", opErr != nil && opErr.Op == opDial && unroutable(err)
}

// unroutable reports that the network has no route to the source. Other dial
// errors, such as running out of file descriptors, are the scanner's own
// problem and say nothing about the source.
func unroutable(err error) bool {
	return hasErrno(err, syscall.ENETUNREACH, errWSANetUnreach) ||
		hasErrno(err, syscall.EHOSTUNREACH, errWSAHostUnreach)
}

// causeOf returns why a request got no response, or "" if Ilune cannot tell.
func causeOf(err error) record.Cause {
	switch {
	case errors.As(err, new(*net.DNSError)):
		return record.CauseDNS
	case hasErrno(err, syscall.ECONNREFUSED, errWSAConnRefused):
		return record.CauseConnectionRefused
	case untrusted(err):
		return record.CauseTLSUntrusted
	case timedOut(err):
		return record.CauseTimeout
	default:
		return ""
	}
}

// hasErrno reports whether err holds errno. On Windows, windowsErrno also
// counts.
func hasErrno(err error, errno, windowsErrno syscall.Errno) bool {
	var got syscall.Errno
	if !errors.As(err, &got) {
		return false
	}
	wanted := []syscall.Errno{errno}
	if runtime.GOOS == "windows" {
		wanted = append(wanted, windowsErrno)
	}
	return slices.Contains(wanted, got)
}

// untrusted reports a certificate the scanner did not accept: signed by an
// authority it does not trust, for another hostname, or expired.
func untrusted(err error) bool {
	return errors.As(err, new(*tls.CertificateVerificationError)) ||
		errors.As(err, new(x509.UnknownAuthorityError)) ||
		errors.As(err, new(x509.HostnameError)) ||
		errors.As(err, new(x509.CertificateInvalidError))
}

// timedOut reports a request that ran out of time before the source answered,
// such as the client's timeout. The end of the scan's own context does not
// count, because it ends the scan, not the unit.
func timedOut(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
