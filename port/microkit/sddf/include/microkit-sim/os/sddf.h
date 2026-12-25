/*
 * os/sddf.h shim for the HOST typecheck build (make microkit-sim): sDDF
 * headers include <os/sddf.h>; on the real image this resolves to
 * include/microkit/os/sddf.h (microkit_* shims). On the host it resolves to
 * this file, which maps onto the fake Microkit stub. Type-level only.
 */
#pragma once
#include "../../../../fake_microkit.h"
typedef microkit_channel sddf_channel;
static inline void sddf_notify(sddf_channel ch) { microkit_notify(ch); }
