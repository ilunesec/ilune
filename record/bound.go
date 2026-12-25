package record

// Bounded returns the line with all text from the source cut to MaxTextLength
// characters: display names, references, identifiers, a key's or certificate's
// description, text in attributes and a warning's message. Such text is never
// refused for its length. Maps are copied, so the caller's line does not
// change. Other lines are returned as they are.
func Bounded(line Line) Line {
	switch typed := line.(type) {
	case Identity:
		typed.DisplayName = bound(typed.DisplayName)
		typed.Attributes = boundAttributes(typed.Attributes)
		return typed
	case Credential:
		typed.Holder = boundRef(typed.Holder)
		typed.Identifiers = boundIdentifiers(typed.Identifiers)
		typed.Attributes = boundAttributes(typed.Attributes)
		return typed
	case SecretEntry:
		typed.Store = boundRef(typed.Store)
		typed.DisplayName = bound(typed.DisplayName)
		typed.KeyInfo = boundKey(typed.KeyInfo)
		typed.Certificate = boundCertificate(typed.Certificate)
		typed.Attributes = boundAttributes(typed.Attributes)
		return typed
	case Relationship:
		typed.From = boundRef(typed.From)
		typed.To = boundRef(typed.To)
		typed.Attributes = boundAttributes(typed.Attributes)
		return typed
	case Warning:
		typed.Message = bound(typed.Message)
		return typed
	default:
		return line
	}
}

func bound(text string) string {
	return boundTo(text, MaxTextLength)
}

// boundTo keeps the first limit characters of text.
func boundTo(text string, limit int) string {
	count := 0
	for i := range text {
		if count == limit {
			return text[:i]
		}
		count++
	}
	return text
}

func boundRef(ref Ref) Ref {
	ref.DisplayName = bound(ref.DisplayName)
	ref.Contact = bound(ref.Contact)
	return ref
}

func boundIdentifiers(identifiers map[string]string) map[string]string {
	if identifiers == nil {
		return nil
	}
	bounded := make(map[string]string, len(identifiers))
	for name, value := range identifiers {
		bounded[name] = bound(value)
	}
	return bounded
}

// boundAttributes cuts the text inside attributes. It handles the types that a
// connector builds, such as []string and Ref, and the ones decoded from JSON,
// such as []any and map[string]any.
func boundAttributes(attributes map[string]any) map[string]any {
	if attributes == nil {
		return nil
	}
	bounded := make(map[string]any, len(attributes))
	for name, value := range attributes {
		bounded[name] = boundValue(value)
	}
	return bounded
}

func boundValue(value any) any {
	switch typed := value.(type) {
	case string:
		return bound(typed)
	case []string:
		return boundStrings(typed)
	case []any:
		return boundItems(typed)
	case Ref:
		return boundRef(typed)
	case map[string]any:
		return boundAttributes(typed)
	default:
		return value
	}
}

func boundStrings(texts []string) []string {
	bounded := make([]string, len(texts))
	for i, text := range texts {
		bounded[i] = bound(text)
	}
	return bounded
}

func boundItems(items []any) []any {
	bounded := make([]any, len(items))
	for i, item := range items {
		bounded[i] = boundValue(item)
	}
	return bounded
}

// boundKey cuts the curve on a copy, because the line may share the struct with
// its caller.
func boundKey(key *EntryKey) *EntryKey {
	if key == nil {
		return nil
	}
	bounded := *key
	bounded.Curve = bound(key.Curve)
	return &bounded
}

// boundCertificate cuts a certificate's text on a copy, because the line may
// share the struct and its list of names with its caller.
func boundCertificate(certificate *EntryCertificate) *EntryCertificate {
	if certificate == nil {
		return nil
	}
	bounded := *certificate
	bounded.Subject = bound(certificate.Subject)
	bounded.Issuer = bound(certificate.Issuer)
	bounded.SignatureAlgorithm = bound(certificate.SignatureAlgorithm)
	bounded.AltNames = nil
	for _, name := range certificate.AltNames {
		bounded.AltNames = append(bounded.AltNames, bound(name))
	}
	return &bounded
}
