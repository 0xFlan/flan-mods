/* SPDX-License-Identifier: MIT */
/*
 * RetailStack full-screen mod browser state for the in-game core.
 *
 * The browser reads the loader-built RsCatalogBlock through the Host pointer
 * and never does file or network I/O.  Staging a mod writes one small request
 * into the SharedBlock; the resident loader turns it into a mailbox marker.
 */
#pragma once

#include <stdint.h>

#include "ol/input.hpp"

namespace ol {

struct View;

/* Clears browser state and takes the catalog block from the active Host. */
void rsBrowserReset();

bool rsBrowserIsOpen();
void rsBrowserOpen();
void rsBrowserClose();

/* Handles one frame of menu input while the browser is open. */
void rsBrowserHandleInput(const Input &input);

/* Checks the loader reply for a pending stage request.  Call every frame. */
void rsBrowserPoll();

/* Fills view.browser and marks the view as open while the browser is open. */
void rsBrowserFillView(View &view);

/* Extra buttons the browser uses (L1/R1), so the game does not see them. */
uint32_t rsBrowserUsedButtons();

} // namespace ol
