package dexadmin

import (
	"encoding/base64"

	"google.golang.org/protobuf/encoding/protowire"
)

// localConnector is Dex's ID for local accounts.
const localConnector = "local"

// Field numbers in the protobuf message that Dex uses as a subject.
const (
	userIDField    protowire.Number = 1
	connectorField protowire.Number = 2
)

// Subject returns the OIDC subject of a local account, which is its user ID and
// connector as protobuf in base64. Ilune uses it to give a new account a role
// before the first sign-in.
func Subject(userID string) string {
	return subjectOf(userID, localConnector)
}

func subjectOf(userID, connector string) string {
	var message []byte
	message = protowire.AppendTag(message, userIDField, protowire.BytesType)
	message = protowire.AppendString(message, userID)
	message = protowire.AppendTag(message, connectorField, protowire.BytesType)
	message = protowire.AppendString(message, connector)
	return base64.RawURLEncoding.EncodeToString(message)
}

// UserID returns the user ID of a local account from its subject. ok is false
// for any other subject.
func UserID(subject string) (string, bool) {
	message, err := base64.RawURLEncoding.DecodeString(subject)
	if err != nil {
		return "", false
	}
	fields, ok := stringFields(message)
	userID := fields[userIDField]
	if !ok || fields[connectorField] != localConnector || userID == "" {
		return "", false
	}
	return userID, Subject(userID) == subject
}

// ConnectorOf returns the sign-in provider that a subject came from, such as
// "local". ok is false if Dex did not issue the subject.
func ConnectorOf(subject string) (string, bool) {
	message, err := base64.RawURLEncoding.DecodeString(subject)
	if err != nil {
		return "", false
	}
	fields, ok := stringFields(message)
	connector := fields[connectorField]
	return connector, ok && connector != "" && fields[userIDField] != ""
}

func stringFields(message []byte) (map[protowire.Number]string, bool) {
	fields := map[protowire.Number]string{}
	for len(message) > 0 {
		number, kind, n := protowire.ConsumeTag(message)
		if n < 0 || kind != protowire.BytesType {
			return nil, false
		}
		message = message[n:]
		value, n := protowire.ConsumeString(message)
		if n < 0 {
			return nil, false
		}
		message = message[n:]
		fields[number] = value
	}
	return fields, true
}
