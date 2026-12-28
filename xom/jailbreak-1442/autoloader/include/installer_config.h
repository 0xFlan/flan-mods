#pragma once

#include "wkali.h"

/* Settings consumed by remote-loader's shared native installer helpers. */
#define INSTALLER_APP_NAME "ElNino eymenhuda's Fork"
#define INSTALLER_TITLE_ID WKAL_TITLE_ID
#define INSTALLER_LOG_PREFIX "[WKALI]"
#define INSTALLER_PARAM_JSON "assets/param.json"
#define INSTALLER_ICON0_PNG "assets/icon0.png"
#define INSTALLER_CACHE_MANIFEST_ROUTE ROUTE_CACHE_MANIFEST

/* Persistent proof that install_app() registered the launcher. Existing files
 * under /user/app are not proof: an earlier failed install can leave them. */
#define INSTALLER_REGISTERED_MARKER "/data/rs/payloads/app-registered"
