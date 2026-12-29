#pragma once

#include "ol/ol.hpp"

/* PC Mods page: shows the loader's read-only PC-mod plan block. */
extern ol::Page pcModsPage;

/* One-line PC mod summary for Status / Logs. */
void writePcModsStatus(ol::TextWriter &out);
