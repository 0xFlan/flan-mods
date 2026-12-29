#pragma once

#include "ol/ol.hpp"

/* PC Mods page: shows the loader's read-only PC-mod install result block. */
extern ol::Page pcModsPage;

/* One-line PC mod summary for Status / Logs. */
void writePcModsStatus(ol::TextWriter &out);
