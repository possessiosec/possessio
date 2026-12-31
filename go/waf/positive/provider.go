// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import "strings"

// ProviderCloudflare is the one provider in front of the edge this package knows (BK-PM39).
const ProviderCloudflare = "cloudflare"

// cloudflareHeaders are the names Cloudflare adds to a request on its way to the origin: always, or when the zone
// turns on a managed transform, bot management or the client certificate headers. The list is closed: a name outside it
// is a header of the client or of the application and has to be learned. Names other proxies also use (x-real-ip,
// x-forwarded-host, traceparent) are left out on purpose.
var cloudflareHeaders = map[string]bool{}

func init() {
	for _, h := range strings.Fields(`cdn-loop true-client-ip cf-connecting-ip cf-connecting-ipv6 cf-pseudo-ipv4 cf-ray
	cf-visitor cf-worker cf-ew-via cf-warp-tag-id cf-device-type
	cf-ipcountry cf-ipcontinent cf-ipcity cf-iplatitude cf-iplongitude cf-region cf-region-code cf-postal-code
	cf-metro-code cf-timezone cf-bot-score cf-verified-bot cf-ja3-hash cf-ja4
	cf-cert-presented cf-cert-revoked cf-cert-verified cf-cert-issuer-dn cf-cert-subject-dn cf-cert-issuer-dn-rfc2253
	cf-cert-subject-dn-rfc2253 cf-cert-issuer-dn-legacy cf-cert-subject-dn-legacy cf-cert-serial
	cf-cert-issuer-serial cf-cert-fingerprint-sha256 cf-cert-fingerprint-sha1 cf-cert-not-before cf-cert-not-after
	cf-cert-ski cf-cert-issuer-ski`) {
		cloudflareHeaders[h] = true
	}
}

// providerHeader says whether the header is one the declared provider adds. Without a declaration no name is.
func providerHeader(provider, name string) bool {
	return provider == ProviderCloudflare && cloudflareHeaders[name]
}
