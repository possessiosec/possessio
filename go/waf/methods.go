// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	ctypes "github.com/corazawaf/coraza/v3/types"
)

// MethodsMetadataKey is the gRPC metadata key the edge sets on the ext_proc stream of an application that declares
// methods beyond the ones every application has (POSSESSIO_APP_n_EXTRA_METHODS, BK-WAF72). The client cannot reach it.
const MethodsMetadataKey = "x-possessio-methods"

// ExtraMethods are the methods an application can declare: the ones the edge forwards and CRS rule 911100 refuses by
// default.
var ExtraMethods = []string{"PUT", "PATCH", "DELETE"}

// crsMethods is the default of the CRS (rule 901160).
var crsMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}

// requestMethods is the list rule 911100 reads for a request whose stream declared these extra methods. It is empty,
// and the list of the rule set stays, when nothing was declared or when any part of the declaration is not exactly one
// of ExtraMethods, once (BK-WAF73).
func (c Config) requestMethods(declared string) string {
	if declared == "" {
		return ""
	}
	base := c.AllowedMethods
	if len(base) == 0 {
		base = crsMethods
	}
	list := append([]string{}, base...)
	seen := map[string]bool{}
	for _, m := range strings.Split(declared, ",") {
		if seen[m] || !slices.Contains(ExtraMethods, m) {
			return ""
		}
		seen[m] = true
		if !slices.Contains(list, m) {
			list = append(list, m)
		}
	}
	return strings.Join(list, " ")
}

// allowMethods sets the variable rule 911100 compares with, for this transaction only. The CRS, and the -allowed-methods
// action, set it only when it is unset.
func allowMethods(tx ctypes.Transaction, methods string) bool {
	st, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false
	}
	st.Variables().TX().Set("allowed_methods", []string{methods})
	return true
}
