/* SPDX-License-Identifier: MIT */
// CRT shims: heap, string/memory, math and runtime startup/exit.
#include "pcm_shim_internal.hpp"

#include <cmath>
#include <cstdlib>
#include <cstring>

namespace pcm {
namespace {

template <typename Fn>
void* fn_addr(Fn fn) {
  return reinterpret_cast<void*>(fn);
}

// ---- Heap ----------------------------------------------------------------

PCM_SHIM_ABI void* shim_malloc(size_t size) {
  return std::malloc(size == 0 ? 1 : size);
}

PCM_SHIM_ABI void* shim_calloc(size_t count, size_t size) {
  if (count != 0 && size > static_cast<size_t>(-1) / count) return nullptr;
  return std::calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
}

PCM_SHIM_ABI void* shim_realloc(void* ptr, size_t size) {
  return std::realloc(ptr, size == 0 ? 1 : size);
}

PCM_SHIM_ABI void shim_free(void* ptr) { std::free(ptr); }

PCM_SHIM_ABI void* shim_aligned_malloc(size_t size, size_t alignment) {
  if (alignment == 0 || (alignment & (alignment - 1)) != 0) return nullptr;
  if (alignment < sizeof(void*)) alignment = sizeof(void*);
  size_t rounded = alignment;
  if (size != 0) {
    if (size > static_cast<size_t>(-1) - (alignment - 1)) return nullptr;
    rounded = ((size + alignment - 1) / alignment) * alignment;
  }
  void* out = nullptr;
#if defined(_MSC_VER)
  out = _aligned_malloc(rounded, alignment);
#else
  if (posix_memalign(&out, alignment, rounded) != 0) return nullptr;
#endif
  return out;
}

PCM_SHIM_ABI void shim_aligned_free(void* ptr) { std::free(ptr); }

// ---- String and memory ---------------------------------------------------

PCM_SHIM_ABI void* shim_memcpy(void* dst, const void* src, size_t n) {
  return std::memcpy(dst, src, n);
}

PCM_SHIM_ABI void* shim_memmove(void* dst, const void* src, size_t n) {
  return std::memmove(dst, src, n);
}

PCM_SHIM_ABI void* shim_memset(void* dst, int value, size_t n) {
  return std::memset(dst, value, n);
}

PCM_SHIM_ABI int shim_memcmp(const void* a, const void* b, size_t n) {
  return std::memcmp(a, b, n);
}

PCM_SHIM_ABI const void* shim_memchr(const void* ptr, int value, size_t n) {
  return std::memchr(ptr, value, n);
}

PCM_SHIM_ABI size_t shim_strlen(const char* s) {
  return s == nullptr ? 0 : std::strlen(s);
}

PCM_SHIM_ABI int shim_strcmp(const char* a, const char* b) {
  if (a == nullptr || b == nullptr) return a == b ? 0 : (a == nullptr ? -1 : 1);
  return std::strcmp(a, b);
}

PCM_SHIM_ABI int shim_strncmp(const char* a, const char* b, size_t n) {
  if (n == 0) return 0;
  if (a == nullptr || b == nullptr) return a == b ? 0 : (a == nullptr ? -1 : 1);
  return std::strncmp(a, b, n);
}

PCM_SHIM_ABI char* shim_strchr(const char* s, int c) {
  if (s == nullptr) return nullptr;
  return const_cast<char*>(std::strchr(s, c));
}

PCM_SHIM_ABI char* shim_strrchr(const char* s, int c) {
  if (s == nullptr) return nullptr;
  return const_cast<char*>(std::strrchr(s, c));
}

PCM_SHIM_ABI char* shim_strstr(const char* haystack, const char* needle) {
  if (haystack == nullptr || needle == nullptr) return nullptr;
  return const_cast<char*>(std::strstr(haystack, needle));
}

PCM_SHIM_ABI size_t shim_wcslen(const char16_t* s) {
  if (s == nullptr) return 0;
  size_t n = 0;
  while (s[n] != 0) ++n;
  return n;
}

char16_t ascii_lower_w(char16_t c) {
  if (c >= u'A' && c <= u'Z') return static_cast<char16_t>(c - u'A' + u'a');
  return c;
}

PCM_SHIM_ABI int shim_wcsicmp(const char16_t* a, const char16_t* b) {
  if (a == nullptr || b == nullptr) return a == b ? 0 : (a == nullptr ? -1 : 1);
  for (;;) {
    const char16_t ca = ascii_lower_w(*a++);
    const char16_t cb = ascii_lower_w(*b++);
    if (ca != cb) return ca < cb ? -1 : 1;
    if (ca == 0) return 0;
  }
}

PCM_SHIM_ABI int shim_wcsnicmp(const char16_t* a, const char16_t* b,
                                size_t n) {
  if (a == nullptr || b == nullptr) return a == b ? 0 : (a == nullptr ? -1 : 1);
  for (size_t i = 0; i < n; ++i) {
    const char16_t ca = ascii_lower_w(a[i]);
    const char16_t cb = ascii_lower_w(b[i]);
    if (ca != cb) return ca < cb ? -1 : 1;
    if (ca == 0) return 0;
  }
  return 0;
}

// ---- Math ----------------------------------------------------------------

PCM_SHIM_ABI float shim_acosf(float x) { return std::acos(x); }
PCM_SHIM_ABI float shim_asinf(float x) { return std::asin(x); }
PCM_SHIM_ABI double shim_atan2(double y, double x) { return std::atan2(y, x); }
PCM_SHIM_ABI float shim_atan2f(float y, float x) { return std::atan2(y, x); }
PCM_SHIM_ABI float shim_atanf(float x) { return std::atan(x); }
PCM_SHIM_ABI double shim_atof(const char* s) {
  return s == nullptr ? 0.0 : std::strtod(s, nullptr);
}
PCM_SHIM_ABI int shim_atoi(const char* s) {
  return s == nullptr ? 0 : std::atoi(s);
}
PCM_SHIM_ABI double shim_ceil(double x) { return std::ceil(x); }
PCM_SHIM_ABI float shim_ceilf(float x) { return std::ceil(x); }
PCM_SHIM_ABI double shim_cos(double x) { return std::cos(x); }
PCM_SHIM_ABI float shim_cosf(float x) { return std::cos(x); }
PCM_SHIM_ABI double shim_exp(double x) { return std::exp(x); }
PCM_SHIM_ABI float shim_expf(float x) { return std::exp(x); }
PCM_SHIM_ABI float shim_exp2f(float x) { return std::exp2(x); }
PCM_SHIM_ABI double shim_floor(double x) { return std::floor(x); }
PCM_SHIM_ABI float shim_floorf(float x) { return std::floor(x); }
PCM_SHIM_ABI double shim_fmod(double x, double y) { return std::fmod(x, y); }
PCM_SHIM_ABI float shim_fmodf(float x, float y) { return std::fmod(x, y); }
PCM_SHIM_ABI double shim_hypot(double x, double y) { return std::hypot(x, y); }
PCM_SHIM_ABI float shim_hypotf(float x, float y) {
  return static_cast<float>(std::hypot(x, y));
}
PCM_SHIM_ABI double shim__hypot(double x, double y) { return std::hypot(x, y); }
PCM_SHIM_ABI float shim__hypotf(float x, float y) {
  return static_cast<float>(std::hypot(x, y));
}
PCM_SHIM_ABI double shim_log(double x) { return std::log(x); }
PCM_SHIM_ABI float shim_logf(float x) { return std::log(x); }
PCM_SHIM_ABI float shim_log2f(float x) { return std::log2(x); }
PCM_SHIM_ABI double shim_pow(double x, double y) { return std::pow(x, y); }
PCM_SHIM_ABI float shim_powf(float x, float y) { return std::pow(x, y); }
PCM_SHIM_ABI float shim_remainderf(float x, float y) {
  return std::remainder(x, y);
}
PCM_SHIM_ABI double shim_round(double x) { return std::round(x); }
PCM_SHIM_ABI float shim_roundf(float x) { return std::round(x); }
PCM_SHIM_ABI double shim_sin(double x) { return std::sin(x); }
PCM_SHIM_ABI float shim_sinf(float x) { return std::sin(x); }
PCM_SHIM_ABI double shim_tan(double x) { return std::tan(x); }
PCM_SHIM_ABI float shim_tanf(float x) { return std::tan(x); }
PCM_SHIM_ABI double shim_trunc(double x) { return std::trunc(x); }
PCM_SHIM_ABI float shim_truncf(float x) { return std::trunc(x); }

uint32_t g_rand_state = 1;

PCM_SHIM_ABI int shim_rand() {
  g_rand_state = g_rand_state * 1103515245u + 12345u;
  return static_cast<int>((g_rand_state >> 16) & 0x7FFFu);
}

PCM_SHIM_ABI void shim_srand(unsigned int seed) { g_rand_state = seed; }

// ---- Runtime -------------------------------------------------------------

using PcmInitFn = void (PCM_SHIM_ABI*)();
using PcmInitFnE = int (PCM_SHIM_ABI*)();

PCM_SHIM_ABI void shim_initterm(void** first, void** last) {
  if (first == nullptr || last == nullptr) return;
  for (void** it = first; it < last; ++it) {
    if (*it == nullptr) continue;
    PcmInitFn fn = reinterpret_cast<PcmInitFn>(*it);
    fn();
  }
}

PCM_SHIM_ABI int shim_initterm_e(void** first, void** last) {
  if (first == nullptr || last == nullptr) return 0;
  for (void** it = first; it < last; ++it) {
    if (*it == nullptr) continue;
    PcmInitFnE fn = reinterpret_cast<PcmInitFnE>(*it);
    const int rc = fn();
    if (rc != 0) return rc;
  }
  return 0;
}

void run_exit_handlers(PcmShim* shim) {
  if (shim == nullptr) return;
  for (int i = shim->exit_handler_count - 1; i >= 0; --i) {
    PcmExitHandler fn = shim->exit_handlers[i];
    if (fn != nullptr) fn();
  }
  shim->exit_handler_count = 0;
}

PCM_SHIM_ABI int shim_register_onexit_function(void*, PcmExitHandler fn) {
  PcmShim* shim = pcm_shim_active();
  if (shim == nullptr || fn == nullptr) return -1;
  if (shim->exit_handler_count >= 32) return -1;
  shim->exit_handlers[shim->exit_handler_count++] = fn;
  return 0;
}

PCM_SHIM_ABI int shim_crt_atexit(PcmExitHandler fn) {
  return shim_register_onexit_function(nullptr, fn);
}

PCM_SHIM_ABI int shim_initialize_onexit_table(void*) { return 0; }

PCM_SHIM_ABI int shim_execute_onexit_table(void*) {
  run_exit_handlers(pcm_shim_active());
  return 0;
}

PCM_SHIM_ABI void shim_cexit() { run_exit_handlers(pcm_shim_active()); }

PCM_SHIM_ABI int shim_initialize_narrow_environment() { return 0; }

PCM_SHIM_ABI int shim_configure_narrow_argv(int mode) {
  (void)mode;
  return 0;
}

PCM_SHIM_ABI int shim_seh_filter_dll(uint32_t code, void* dispatcher) {
  (void)code;
  (void)dispatcher;
  return 0;
}

PCM_SHIM_ABI void shim_std_type_info_destroy_list(void*) {}

// Exception handling cannot unwind converted frames in the shim. These
// handlers report "continue search" and never throw.
PCM_SHIM_ABI int32_t shim_c_specific_handler(void*, uint64_t, void*, void*) {
  return 1;  // ExceptionContinueSearch
}
PCM_SHIM_ABI int32_t shim_cxx_frame_handler3(void*, uint64_t, void*, void*) {
  return 1;
}
PCM_SHIM_ABI void shim_cxx_throw_exception(void* object, void* info) {
  (void)object;
  (void)info;
  PcmShim* shim = pcm_shim_active();
  if (shim != nullptr && shim->host.log != nullptr) {
    shim->host.log(shim->host.ctx, "C++ exception ignored by pcm shim");
  }
}

// A converted package runs inside the loader. exit/abort cannot end the
// loader process, so they only stop the caller from continuing here.
PCM_SHIM_ABI void shim_exit(int code) { (void)code; }
PCM_SHIM_ABI void shim__exit(int code) { (void)code; }
PCM_SHIM_ABI void shim_abort() {}

const PcmShimEntry kCrtEntries[] = {
    {"ucrtbase!malloc", fn_addr(&shim_malloc)},
    {"ucrtbase!calloc", fn_addr(&shim_calloc)},
    {"ucrtbase!realloc", fn_addr(&shim_realloc)},
    {"ucrtbase!free", fn_addr(&shim_free)},
    {"ucrtbase!_aligned_malloc", fn_addr(&shim_aligned_malloc)},
    {"ucrtbase!_aligned_free", fn_addr(&shim_aligned_free)},
    {"ucrtbase!memcpy", fn_addr(&shim_memcpy)},
    {"ucrtbase!memmove", fn_addr(&shim_memmove)},
    {"ucrtbase!memset", fn_addr(&shim_memset)},
    {"ucrtbase!memcmp", fn_addr(&shim_memcmp)},
    {"ucrtbase!memchr", fn_addr(&shim_memchr)},
    {"ucrtbase!strlen", fn_addr(&shim_strlen)},
    {"ucrtbase!strcmp", fn_addr(&shim_strcmp)},
    {"ucrtbase!strncmp", fn_addr(&shim_strncmp)},
    {"ucrtbase!strchr", fn_addr(&shim_strchr)},
    {"ucrtbase!strrchr", fn_addr(&shim_strrchr)},
    {"ucrtbase!strstr", fn_addr(&shim_strstr)},
    {"ucrtbase!wcslen", fn_addr(&shim_wcslen)},
    {"ucrtbase!_wcsicmp", fn_addr(&shim_wcsicmp)},
    {"ucrtbase!_wcsnicmp", fn_addr(&shim_wcsnicmp)},
    {"vcruntime140!memcpy", fn_addr(&shim_memcpy)},
    {"vcruntime140!memmove", fn_addr(&shim_memmove)},
    {"vcruntime140!memset", fn_addr(&shim_memset)},
    {"vcruntime140!memcmp", fn_addr(&shim_memcmp)},
    {"vcruntime140!__std_type_info_destroy_list",
     fn_addr(&shim_std_type_info_destroy_list)},
    {"vcruntime140!__c_specific_handler", fn_addr(&shim_c_specific_handler)},
    {"vcruntime140!__cxxframehandler3", fn_addr(&shim_cxx_frame_handler3)},
    {"vcruntime140!_cxxthrowexception", fn_addr(&shim_cxx_throw_exception)},
    {"vcruntime140!_initterm", fn_addr(&shim_initterm)},
    {"vcruntime140!_initterm_e", fn_addr(&shim_initterm_e)},
    {"vcruntime140!_seh_filter_dll", fn_addr(&shim_seh_filter_dll)},
    {"ucrtbase!acosf", fn_addr(&shim_acosf)},
    {"ucrtbase!asinf", fn_addr(&shim_asinf)},
    {"ucrtbase!atan2", fn_addr(&shim_atan2)},
    {"ucrtbase!atan2f", fn_addr(&shim_atan2f)},
    {"ucrtbase!atanf", fn_addr(&shim_atanf)},
    {"ucrtbase!atof", fn_addr(&shim_atof)},
    {"ucrtbase!atoi", fn_addr(&shim_atoi)},
    {"ucrtbase!ceil", fn_addr(&shim_ceil)},
    {"ucrtbase!ceilf", fn_addr(&shim_ceilf)},
    {"ucrtbase!cos", fn_addr(&shim_cos)},
    {"ucrtbase!cosf", fn_addr(&shim_cosf)},
    {"ucrtbase!exp", fn_addr(&shim_exp)},
    {"ucrtbase!expf", fn_addr(&shim_expf)},
    {"ucrtbase!exp2f", fn_addr(&shim_exp2f)},
    {"ucrtbase!floor", fn_addr(&shim_floor)},
    {"ucrtbase!floorf", fn_addr(&shim_floorf)},
    {"ucrtbase!fmod", fn_addr(&shim_fmod)},
    {"ucrtbase!fmodf", fn_addr(&shim_fmodf)},
    {"ucrtbase!hypot", fn_addr(&shim_hypot)},
    {"ucrtbase!hypotf", fn_addr(&shim_hypotf)},
    {"ucrtbase!_hypot", fn_addr(&shim__hypot)},
    {"ucrtbase!_hypotf", fn_addr(&shim__hypotf)},
    {"ucrtbase!log", fn_addr(&shim_log)},
    {"ucrtbase!logf", fn_addr(&shim_logf)},
    {"ucrtbase!log2f", fn_addr(&shim_log2f)},
    {"ucrtbase!pow", fn_addr(&shim_pow)},
    {"ucrtbase!powf", fn_addr(&shim_powf)},
    {"ucrtbase!rand", fn_addr(&shim_rand)},
    {"ucrtbase!remainderf", fn_addr(&shim_remainderf)},
    {"ucrtbase!round", fn_addr(&shim_round)},
    {"ucrtbase!roundf", fn_addr(&shim_roundf)},
    {"ucrtbase!sin", fn_addr(&shim_sin)},
    {"ucrtbase!sinf", fn_addr(&shim_sinf)},
    {"ucrtbase!srand", fn_addr(&shim_srand)},
    {"ucrtbase!tan", fn_addr(&shim_tan)},
    {"ucrtbase!tanf", fn_addr(&shim_tanf)},
    {"ucrtbase!trunc", fn_addr(&shim_trunc)},
    {"ucrtbase!truncf", fn_addr(&shim_truncf)},
    {"ucrtbase!_initterm", fn_addr(&shim_initterm)},
    {"ucrtbase!_initterm_e", fn_addr(&shim_initterm_e)},
    {"ucrtbase!__std_type_info_destroy_list",
     fn_addr(&shim_std_type_info_destroy_list)},
    {"ucrtbase!_cexit", fn_addr(&shim_cexit)},
    {"ucrtbase!_configure_narrow_argv", fn_addr(&shim_configure_narrow_argv)},
    {"ucrtbase!_crt_atexit", fn_addr(&shim_crt_atexit)},
    {"ucrtbase!_execute_onexit_table", fn_addr(&shim_execute_onexit_table)},
    {"ucrtbase!_exit", fn_addr(&shim__exit)},
    {"ucrtbase!_initialize_narrow_environment",
     fn_addr(&shim_initialize_narrow_environment)},
    {"ucrtbase!_initialize_onexit_table", fn_addr(&shim_initialize_onexit_table)},
    {"ucrtbase!_register_onexit_function", fn_addr(&shim_register_onexit_function)},
    {"ucrtbase!_seh_filter_dll", fn_addr(&shim_seh_filter_dll)},
    {"ucrtbase!abort", fn_addr(&shim_abort)},
    {"ucrtbase!exit", fn_addr(&shim_exit)},
};

}  // namespace

const PcmShimEntry* pcm_shim_crt_entries(size_t* count) {
  if (count != nullptr) *count = sizeof(kCrtEntries) / sizeof(kCrtEntries[0]);
  return kCrtEntries;
}

}  // namespace pcm
