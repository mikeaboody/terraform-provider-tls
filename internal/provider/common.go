// Copyright IBM Corp. 2017, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var pemStringRegexp = regexp.MustCompile(`^-----BEGIN [[:alpha:] ]+-----\n(.|\s)+\n-----END [[:alpha:] ]+-----\n?$`)

// hashForState computes the hexadecimal representation of the SHA1 checksum of a string.
// This is used by most resources/data-sources here to compute their Unique Identifier (ID).
func hashForState(value string) string {
	if value == "" {
		return ""
	}
	hash := sha1.Sum([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(hash[:])
}

// overridableTimeFunc normally returns time.Now(),
// but it is overridden during testing to simulate an arbitrary value of "now".
var overridableTimeFunc = func() time.Time {
	return time.Now()
}

// updatedUsingPlan is to be used as part of resource.Resource `Update`.
// It takes the resource.UpdateRequest `Plan` and sets it on resource.UpdateResponse State.
//
// Use this if the planned values should just be copied over into the new state.
func updatedUsingPlan(ctx context.Context, req *resource.UpdateRequest, res *resource.UpdateResponse, model interface{}) {
	// Read the plan
	res.Diagnostics.Append(req.Plan.Get(ctx, model)...)
	if res.Diagnostics.HasError() {
		return
	}

	// Set it as the new state
	res.Diagnostics.Append(res.State.Set(ctx, model)...)
}

// requireReplaceIfStateContainsPEMString returns a planmodifier.String that triggers a
// replacement of the resource if (and only if) all the conditions of a resource.RequiresReplace are met,
// and the attribute value is a PEM string.
func requireReplaceIfStateContainsPEMString() planmodifier.String {
	description := "Attribute requires replacement if it contains a PEM string"

	return stringplanmodifier.RequiresReplaceIf(func(ctx context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		// NOTE: If we reach this point, we know a change has been detected and that is known AND not-null

		// If the value is indeed a PEM, and
		if pemStringRegexp.MatchString(req.StateValue.ValueString()) {
			resp.RequiresReplace = true
			return
		}
	}, description, description)
}

func requireReplaceIfStateContainsPEMStringUnlessWriteOnly(writeOnlyAttribute string) planmodifier.String {
	description := "Attribute requires replacement if it contains a PEM string and no paired write-only argument is configured"

	return stringplanmodifier.RequiresReplaceIf(func(ctx context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		var writeOnlyValue types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(writeOnlyAttribute), &writeOnlyValue)...)
		if resp.Diagnostics.HasError() {
			return
		}

		if !writeOnlyValue.IsNull() && !writeOnlyValue.IsUnknown() {
			return
		}

		if pemStringRegexp.MatchString(req.StateValue.ValueString()) {
			resp.RequiresReplace = true
		}
	}, description, description)
}

func requireReplaceIfWriteOnlyVersionChanges(writeOnlyAttribute string) planmodifier.Int64 {
	description := "Attribute requires replacement when the paired write-only argument version changes"

	return int64planmodifier.RequiresReplaceIf(func(ctx context.Context, req planmodifier.Int64Request, resp *int64planmodifier.RequiresReplaceIfFuncResponse) {
		var writeOnlyValue types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(writeOnlyAttribute), &writeOnlyValue)...)
		if resp.Diagnostics.HasError() {
			return
		}

		if writeOnlyValue.IsNull() || writeOnlyValue.IsUnknown() {
			return
		}

		if req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
			return
		}

		if req.StateValue.ValueInt64() != req.PlanValue.ValueInt64() {
			resp.RequiresReplace = true
		}
	}, description, description)
}
