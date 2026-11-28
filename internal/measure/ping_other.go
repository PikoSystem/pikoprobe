// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package measure

import (
	"context"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

func (r Runner) ping(_ context.Context, m proto.Measurement, res *proto.Result) {
	res.Sent = m.Count
	res.Error = "ping is only supported on Linux"
}
