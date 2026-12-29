/* SPDX-License-Identifier: MIT */
// Build-time detection for C++ exception support. The runtime keeps its normal
// guarded API when exceptions are enabled and compiles with -fno-exceptions.
#pragma once

#ifndef PCM_HAS_EXCEPTIONS
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
#define PCM_HAS_EXCEPTIONS 1
#else
#define PCM_HAS_EXCEPTIONS 0
#endif
#endif
