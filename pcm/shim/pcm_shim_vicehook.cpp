/* SPDX-License-Identifier: MIT */
// ViceHook shims: script/native bridge, input, overlay drawing, events and
// entity spawn. All real work is forwarded to host callbacks.
#include "pcm_shim_internal.hpp"

#include <cstring>

namespace pcm {
namespace {

template <typename Fn>
void* fn_addr(Fn fn) {
  return reinterpret_cast<void*>(fn);
}

PcmShim* active() { return pcm_shim_active(); }

// Copy UTF-8 into OUT like ViceHook's copyOutUtf8: never write more than CAP
// bytes (including the NUL when CAP > 0) and return the full length.
int write_text8(const char* src, char* out, int cap) {
  const size_t len = src != nullptr ? std::strlen(src) : 0;
  if (out != nullptr && cap > 0) {
    const size_t take =
        len < static_cast<size_t>(cap - 1) ? len : static_cast<size_t>(cap - 1);
    if (take > 0) std::memcpy(out, src, take);
    out[take] = '\0';
  }
  return static_cast<int>(len);
}

const char* host_string(const char* value, const char* fallback) {
  return value != nullptr ? value : fallback;
}

// ---- Script and native bridge --------------------------------------------

PCM_SHIM_ABI void shim_scriptRegister(void* module, PcmScriptMain main) {
  PcmShim* s = active();
  if (s == nullptr || main == nullptr) return;
  if (s->script_count < 32) {
    s->script_modules[s->script_count] = module;
    s->scripts[s->script_count] = main;
    ++s->script_count;
  }
  if (s->host.script_launch != nullptr) {
    s->host.script_launch(s->host.ctx, main);
  }
}

PCM_SHIM_ABI void shim_scriptRegisterAdditionalThread(void* module,
                                                      PcmScriptMain main) {
  shim_scriptRegister(module, main);
}

PCM_SHIM_ABI void shim_scriptUnregister(void* module) {
  PcmShim* s = active();
  if (s == nullptr) return;
  int out = 0;
  for (int i = 0; i < s->script_count; ++i) {
    if (s->script_modules[i] == module) continue;
    s->script_modules[out] = s->script_modules[i];
    s->scripts[out] = s->scripts[i];
    ++out;
  }
  s->script_count = out;
}

PCM_SHIM_ABI void shim_scriptWait(uint32_t ms) {
  PcmShim* s = active();
  if (s != nullptr && s->host.sleep_ms != nullptr) {
    s->host.sleep_ms(s->host.ctx, ms == 0xFFFFFFFFu ? 1u : ms);
  }
}

PCM_SHIM_ABI void shim_nativeInit(uint64_t id) {
  PcmShim* s = active();
  if (s == nullptr) return;
  s->native_id = id;
  s->native_argc = 0;
}

PCM_SHIM_ABI void shim_nativePush64(uint64_t cell) {
  PcmShim* s = active();
  if (s == nullptr || s->native_argc >= 16) return;
  s->native_args[s->native_argc++] = cell;
}

uint64_t g_native_fallback[16] = {};

PCM_SHIM_ABI uint64_t* shim_nativeCall() {
  PcmShim* s = active();
  if (s == nullptr) return g_native_fallback;
  std::memset(s->native_result, 0, sizeof(s->native_result));
  if (s->host.native_call != nullptr) {
    const int written = s->host.native_call(
        s->host.ctx, s->native_id, s->native_args, s->native_argc,
        s->native_result, 16);
    if (written < 0) std::memset(s->native_result, 0, sizeof(s->native_result));
  }
  return s->native_result;
}

PCM_SHIM_ABI int32_t shim_nativeExists(uint64_t id) {
  PcmShim* s = active();
  if (s != nullptr && s->host.native_exists != nullptr) {
    return s->host.native_exists(s->host.ctx, id) != 0 ? 1 : 0;
  }
  return 0;
}

// ---- Input ---------------------------------------------------------------

PCM_SHIM_ABI void shim_keyboardHandlerRegister(PcmKeyboardHandler handler) {
  PcmShim* s = active();
  if (s == nullptr || handler == nullptr || s->keyboard_handler_count >= 16) {
    return;
  }
  for (int i = 0; i < s->keyboard_handler_count; ++i) {
    if (s->keyboard_handlers[i] == handler) return;
  }
  s->keyboard_handlers[s->keyboard_handler_count++] = handler;
}

PCM_SHIM_ABI void shim_keyboardHandlerUnregister(PcmKeyboardHandler handler) {
  PcmShim* s = active();
  if (s == nullptr || handler == nullptr) return;
  int out = 0;
  for (int i = 0; i < s->keyboard_handler_count; ++i) {
    if (s->keyboard_handlers[i] == handler) continue;
    s->keyboard_handlers[out++] = s->keyboard_handlers[i];
  }
  s->keyboard_handler_count = out;
}

PCM_SHIM_ABI void shim_blockGameInput(uint32_t what) {
  PcmShim* s = active();
  if (s == nullptr) return;
  s->last_block_input = static_cast<int>(what);
  if (s->host.block_input != nullptr) s->host.block_input(s->host.ctx, what);
}

PCM_SHIM_ABI void shim_blockGameKey(int32_t vk) {
  PcmShim* s = active();
  if (s == nullptr) return;
  s->last_block_key = vk;
  if (s->host.block_input != nullptr) {
    s->host.block_input(s->host.ctx, 0x80000000u | static_cast<uint32_t>(vk));
  }
}

PCM_SHIM_ABI int32_t shim_keyToText(uint32_t vk, char* out, int32_t cap) {
  char text = 0;
  if (vk >= '0' && vk <= '9') {
    text = static_cast<char>(vk);
  } else if (vk >= 'A' && vk <= 'Z') {
    text = static_cast<char>(vk - 'A' + 'a');
  } else if (vk == 0x20) {
    text = ' ';
  }
  if (out != nullptr && cap > 0) {
    out[0] = text;
    if (cap > 1) out[1] = '\0';
  }
  return text != 0 ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_getPadState(void* out) {
  if (out == nullptr) return 0;
  std::memset(out, 0, 12);
  PcmShim* s = active();
  if (s != nullptr && s->host.get_pad_state != nullptr) {
    return s->host.get_pad_state(s->host.ctx, out) != 0 ? 1 : 0;
  }
  return 0;
}

PCM_SHIM_ABI int32_t shim_getPadKind() { return 0; }

PCM_SHIM_ABI int32_t shim_getMouseState(void* out) {
  if (out == nullptr) return 0;
  std::memset(out, 0, 24);
  const uint32_t size = 24;
  std::memcpy(out, &size, sizeof(size));
  return 0;  // no game window in front in the shim
}

// ---- Overlay drawing -----------------------------------------------------

PCM_SHIM_ABI void shim_drawRect(float x, float y, float w, float h,
                                uint32_t rgba) {
  PcmShim* s = active();
  if (s != nullptr && s->host.draw_rect != nullptr) {
    s->host.draw_rect(s->host.ctx, x, y, w, h, rgba);
  }
}

PCM_SHIM_ABI void shim_drawText(const char* utf8, float x, float y, float size,
                                uint32_t rgba, int32_t align) {
  PcmShim* s = active();
  if (s != nullptr && s->host.draw_text != nullptr && utf8 != nullptr) {
    s->host.draw_text(s->host.ctx, utf8, x, y, size, rgba, align);
  }
}

PCM_SHIM_ABI void shim_drawTextFont(const char* utf8, float x, float y,
                                    float size, uint32_t rgba, int32_t align,
                                    int32_t font) {
  (void)font;
  shim_drawText(utf8, x, y, size, rgba, align);
}

PCM_SHIM_ABI void shim_drawLine(float x1, float y1, float x2, float y2,
                                float width, uint32_t rgba) {
  (void)x1;
  (void)y1;
  (void)x2;
  (void)y2;
  (void)width;
  (void)rgba;
}

PCM_SHIM_ABI float shim_getTextWidth(const char* utf8, float size) {
  PcmShim* s = active();
  if (s != nullptr && s->host.text_width != nullptr && utf8 != nullptr) {
    return s->host.text_width(s->host.ctx, utf8, size);
  }
  return 0.0f;
}

PCM_SHIM_ABI int32_t shim_createTexture(const char* utf8_path) {
  PcmShim* s = active();
  if (s != nullptr && s->host.create_texture != nullptr && utf8_path != nullptr) {
    return s->host.create_texture(s->host.ctx, utf8_path);
  }
  return -1;
}

PCM_SHIM_ABI int32_t shim_createTextureFromPixels(const uint32_t* bgra,
                                                  int32_t width,
                                                  int32_t height) {
  PcmShim* s = active();
  if (s != nullptr && s->host.create_texture_from_pixels != nullptr &&
      bgra != nullptr && width > 0 && height > 0) {
    return s->host.create_texture_from_pixels(s->host.ctx, bgra, width, height);
  }
  return -1;
}

PCM_SHIM_ABI int32_t shim_setTexturePixels(int32_t texture,
                                           const uint32_t* bgra, int32_t width,
                                           int32_t height) {
  (void)texture;
  (void)bgra;
  (void)width;
  (void)height;
  return 0;
}

PCM_SHIM_ABI void shim_drawImage(int32_t texture, float x, float y, float w,
                                 float h, float opacity) {
  PcmShim* s = active();
  if (s != nullptr && s->host.draw_image != nullptr) {
    s->host.draw_image(s->host.ctx, texture, x, y, w, h, opacity);
  }
}

PCM_SHIM_ABI void shim_showNotification(const char* utf8) {
  PcmShim* s = active();
  if (s != nullptr && s->host.show_notification != nullptr && utf8 != nullptr) {
    s->host.show_notification(s->host.ctx, utf8);
  }
}

// ---- Misc ----------------------------------------------------------------

constexpr uint32_t kGameVersion = 1794606036u;  // Xbox Series 1.0.2.1
constexpr uint32_t kHookVersion = 0x00210000u;  // 0.33.0

PCM_SHIM_ABI uint32_t shim_getGameVersion() { return kGameVersion; }

PCM_SHIM_ABI int32_t shim_getGameBuildName(char* out, int32_t cap) {
  PcmShim* s = active();
  const char* name = host_string(s != nullptr ? s->host.game_build_name : nullptr,
                                 "Xbox Series 1.0.2.1");
  return write_text8(name, out, cap);
}

PCM_SHIM_ABI uint32_t shim_getHookVersion() { return kHookVersion; }

PCM_SHIM_ABI int32_t shim_getHookBuild(char* out, int32_t cap) {
  PcmShim* s = active();
  const char* build = host_string(s != nullptr ? s->host.hook_build : nullptr,
                                  "0.33.0-shim");
  return write_text8(build, out, cap);
}

PCM_SHIM_ABI int32_t shim_getHookFeature(const char* name) {
  if (name == nullptr || name[0] == '\0') return -1;
  return pcm_shim_vicehook_lookup(name) != nullptr ? 0 : -1;
}

PCM_SHIM_ABI bool shim_gameStoryKnown() { return false; }

PCM_SHIM_ABI int32_t shim_gameInView() { return 1; }

PCM_SHIM_ABI void shim_logLine(const char* utf8) {
  PcmShim* s = active();
  if (s != nullptr && s->host.log != nullptr && utf8 != nullptr) {
    s->host.log(s->host.ctx, utf8);
  }
}

PCM_SHIM_ABI void* shim_getGameBase() {
  PcmShim* s = active();
  if (s == nullptr) return nullptr;
  return reinterpret_cast<void*>(static_cast<uintptr_t>(s->host.game_base));
}

// ---- Entity spawn --------------------------------------------------------

struct PcmVec3 {
  float x;
  float y;
  float z;
  float w;
};
static_assert(sizeof(PcmVec3) == 16, "Vector3 size");

struct PcmEntity {
  uint64_t a;
  uint64_t b;
};
static_assert(sizeof(PcmEntity) == 16, "Entity size");

int32_t spawn_entity(int kind, uint64_t model_key, PcmVec3 pos, float heading,
                     PcmEntity* out) {
  if (out != nullptr) std::memset(out, 0, sizeof(*out));
  PcmShim* s = active();
  if (s == nullptr || s->host.spawn_entity == nullptr) return 0;
  const int rc = s->host.spawn_entity(s->host.ctx, kind, model_key, pos.x,
                                      pos.y, pos.z, heading, out);
  return rc != 0 ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_spawnObject(uint64_t model_key, PcmVec3 pos,
                                      PcmEntity* out) {
  return spawn_entity(0, model_key, pos, 0.0f, out);
}

PCM_SHIM_ABI int32_t shim_spawnVehicle(uint64_t model_key, PcmVec3 pos,
                                       float heading, PcmEntity* out) {
  return spawn_entity(1, model_key, pos, heading, out);
}

PCM_SHIM_ABI int32_t shim_spawnPed(uint64_t model_key, PcmVec3 pos,
                                   float heading, PcmEntity* out) {
  return spawn_entity(2, model_key, pos, heading, out);
}

// ---- Events --------------------------------------------------------------

PCM_SHIM_ABI int32_t shim_eventSubscribe(void* module, const char* name,
                                         PcmEventHandler handler, void* ctx) {
  (void)module;
  PcmShim* s = active();
  if (s == nullptr || s->host.event_subscribe == nullptr) return 0;
  if (name == nullptr || handler == nullptr) return 0;
  return s->host.event_subscribe(s->host.ctx, name, handler, ctx);
}

PCM_SHIM_ABI int32_t shim_eventUnsubscribe(int32_t id) {
  PcmShim* s = active();
  if (s == nullptr || s->host.event_unsubscribe == nullptr) return 0;
  return s->host.event_unsubscribe(s->host.ctx, id) != 0 ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_eventEmit(const char* name, const char* json) {
  PcmShim* s = active();
  if (s == nullptr || s->host.event_emit == nullptr || name == nullptr) return 0;
  return s->host.event_emit(s->host.ctx, name, json) != 0 ? 1 : 0;
}

const PcmShimEntry kVicehookEntries[] = {
    {"vicehook!scriptregister", fn_addr(&shim_scriptRegister)},
    {"vicehook!scriptregisteradditionalthread",
     fn_addr(&shim_scriptRegisterAdditionalThread)},
    {"vicehook!scriptunregister", fn_addr(&shim_scriptUnregister)},
    {"vicehook!scriptwait", fn_addr(&shim_scriptWait)},
    {"vicehook!nativeinit", fn_addr(&shim_nativeInit)},
    {"vicehook!nativepush64", fn_addr(&shim_nativePush64)},
    {"vicehook!nativecall", fn_addr(&shim_nativeCall)},
    {"vicehook!nativeexists", fn_addr(&shim_nativeExists)},
    {"vicehook!keyboardhandlerregister",
     fn_addr(&shim_keyboardHandlerRegister)},
    {"vicehook!keyboardhandlerunregister",
     fn_addr(&shim_keyboardHandlerUnregister)},
    {"vicehook!blockgameinput", fn_addr(&shim_blockGameInput)},
    {"vicehook!blockgamekey", fn_addr(&shim_blockGameKey)},
    {"vicehook!keytotext", fn_addr(&shim_keyToText)},
    {"vicehook!getpadstate", fn_addr(&shim_getPadState)},
    {"vicehook!getpadkind", fn_addr(&shim_getPadKind)},
    {"vicehook!getmousestate", fn_addr(&shim_getMouseState)},
    {"vicehook!drawrect", fn_addr(&shim_drawRect)},
    {"vicehook!drawtext", fn_addr(&shim_drawText)},
    {"vicehook!drawtextfont", fn_addr(&shim_drawTextFont)},
    {"vicehook!drawline", fn_addr(&shim_drawLine)},
    {"vicehook!gettextwidth", fn_addr(&shim_getTextWidth)},
    {"vicehook!createtexture", fn_addr(&shim_createTexture)},
    {"vicehook!createtexturefrompixels",
     fn_addr(&shim_createTextureFromPixels)},
    {"vicehook!settexturepixels", fn_addr(&shim_setTexturePixels)},
    {"vicehook!drawimage", fn_addr(&shim_drawImage)},
    {"vicehook!shownotification", fn_addr(&shim_showNotification)},
    {"vicehook!getgameversion", fn_addr(&shim_getGameVersion)},
    {"vicehook!getgamebuildname", fn_addr(&shim_getGameBuildName)},
    {"vicehook!gethookversion", fn_addr(&shim_getHookVersion)},
    {"vicehook!gethookbuild", fn_addr(&shim_getHookBuild)},
    {"vicehook!gethookfeature", fn_addr(&shim_getHookFeature)},
    {"vicehook!gamestoryknown", fn_addr(&shim_gameStoryKnown)},
    {"vicehook!gameinview", fn_addr(&shim_gameInView)},
    {"vicehook!logline", fn_addr(&shim_logLine)},
    {"vicehook!getgamebase", fn_addr(&shim_getGameBase)},
    {"vicehook!spawnobject", fn_addr(&shim_spawnObject)},
    {"vicehook!spawnvehicle", fn_addr(&shim_spawnVehicle)},
    {"vicehook!spawnped", fn_addr(&shim_spawnPed)},
    {"vicehook!eventsubscribe", fn_addr(&shim_eventSubscribe)},
    {"vicehook!eventunsubscribe", fn_addr(&shim_eventUnsubscribe)},
    {"vicehook!eventemit", fn_addr(&shim_eventEmit)},
};

}  // namespace

void* pcm_shim_vicehook_lookup(const char* export_name) {
  if (export_name == nullptr || export_name[0] == '\0') return nullptr;
  char lower[128];
  size_t i = 0;
  for (; export_name[i] != '\0'; ++i) {
    if (i + 1 >= sizeof(lower)) return nullptr;
    unsigned char c = static_cast<unsigned char>(export_name[i]);
    if (c < 0x20 || c > 0x7E) return nullptr;
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
    lower[i] = static_cast<char>(c);
  }
  lower[i] = '\0';
  const size_t count = sizeof(kVicehookEntries) / sizeof(kVicehookEntries[0]);
  for (size_t e = 0; e < count; ++e) {
    const char* key = kVicehookEntries[e].key;
    const char* name = key + 9;  // after "vicehook!"
    if (std::strcmp(name, lower) == 0) return kVicehookEntries[e].fn;
  }
  return nullptr;
}

const PcmShimEntry* pcm_shim_vicehook_entries(size_t* count) {
  if (count != nullptr) {
    *count = sizeof(kVicehookEntries) / sizeof(kVicehookEntries[0]);
  }
  return kVicehookEntries;
}

}  // namespace pcm
