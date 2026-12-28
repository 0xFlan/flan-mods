#include "about/about.hpp"

#include "ol_build.hpp"

using namespace ol;

namespace {

constexpr Item items[] = {
    Info(version::menuName, [](TextWriter &out) { out.append(version::menu); }),
    Info("Build ID", [](TextWriter &out) { out.append(version::build); }),
    Info("Game", [](TextWriter &out) { out.append(gameVersion()); }),
    Info("Credit", [](TextWriter &out) { out.append("github.com/0xFlan"); }),
    Info("License", [](TextWriter &out) { out.append("MIT"); }),
};

} // namespace

const Page aboutPage = {
    .title = "About",
    .items = items,
    .note = [](TextWriter &out) { out.append("v", version::menu); },
};
