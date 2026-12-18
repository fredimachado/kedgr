package cloudflare

// ValidResourceID reports whether id satisfies the provider's resource-ID grammar.
func ValidResourceID(id string) bool { return validResourceID(id) }
