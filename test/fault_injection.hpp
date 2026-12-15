#pragma once

// Test-only helper that makes selected OpenSSL, fork() and signal calls fail on
// demand, so error handling that cannot be reached with real inputs can be
// tested.  It works by defining those functions in the test executable, which
// then take precedence over the library versions for every caller in the
// process.  Faults are armed per thread and fire only once.

#include <string>

namespace fault
{

/** Make call number 'skip' (0 = the next one) of 'function' fail, once. */
void arm(const std::string& function, int skip = 0);

/** Disarm everything and remove the verify error override. */
void clear();

/** Make X509_STORE_CTX_get_error() report 'error' on this thread. */
void overrideVerifyError(int error);

/** Returns true if fault injection is effective in this process.
 *
 *  It is not when something else (for example a sanitizer runtime) provides
 *  the entry points ahead of the test executable. */
bool works();

} // namespace fault
